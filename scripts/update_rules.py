#!/usr/bin/env python3
"""Synchronize selected Quantumult X rules while retaining curated rules."""

import concurrent.futures
from datetime import datetime, timezone
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.request
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
GEO_URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{}.list"
ACL_URL = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/{}.list"
AI_URL = "https://raw.githubusercontent.com/VPSDance/ai-proxy-rules/main/rules/quantumult-x/{}.list"
BEGIN = "# BEGIN AUTO UPSTREAM"
END = "# END AUTO UPSTREAM"

# Sources are limited to the services in the manually curated sections.
SECTIONS = {
    "AI.list": {
        "ChatGPT": ("geo:openai", "acl:OpenAi"),
        "Gemini": ("geo:google-gemini",),
        "Claude": ("geo:anthropic",), "Grok": ("geo:xai",),
        "Perplexity": ("geo:perplexity",), "GitHub Copilot": ("geo:github-copilot",),
        "Cursor": ("geo:cursor",), "OpenRouter": ("ai:openrouter",),
        "Hugging Face": ("geo:huggingface",),
    },
    "Software.list": {
        "YouTubeMusic": ("acl:YouTubeMusic",),
        "YouTube": ("geo:youtube", "acl:YouTube"),
        "X": ("geo:twitter",), "Telegram": ("geo:telegram",),
        "Spotify": ("geo:spotify", "acl:Spotify"),
        "Meta": ("geo:facebook",),
        "GitHub": ("geo:github",), "Google": ("geo:google",),
        "Discord": ("geo:discord",), "Microsoft / OneDrive": ("geo:microsoft",),
        "Dropbox": ("geo:dropbox",), "Notion": ("geo:notion",),
    },
    "China.list": {
        "微信、微信支付和腾讯常用服务": ("geo:tencent",),
        "支付宝、淘宝、天猫和闲鱼": ("geo:alibaba",),
        "京东": ("geo:jd",), "抖音": ("geo:douyin",),
        "哔哩哔哩": ("geo:bilibili",),
        "高德地图、百度": ("geo:baidu",),
        "美团、大众点评、小红书、微博、知乎、拼多多": ("geo:meituan", "geo:xiaohongshu", "geo:zhihu"),
    },
}
SUPPORTED = {"host", "host-suffix", "host-keyword", "host-wildcard", "user-agent", "ip-cidr", "ip6-cidr", "ip-asn"}


def parse_rule(line, source):
    parts = [part.strip() for part in line.split(",")]
    if len(parts) != 3 or any(not part for part in parts):
        raise ValueError(f"Malformed rule in {source}: {line}")
    kind, value, _ = parts
    kind = kind.lower()
    if kind not in SUPPORTED:
        raise ValueError(f"Unsupported rule type in {source}: {kind}")
    if kind in {"host", "host-suffix"}:
        value = value.lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value) or ".." in value:
            raise ValueError(f"Invalid domain in {source}: {value}")
    if kind in {"ip-cidr", "ip6-cidr"}:
        network = ipaddress.ip_network(value, strict=True)
        expected_version = 4 if kind == "ip-cidr" else 6
        if network.version != expected_version:
            raise ValueError(f"Incorrect IP version in {source}: {value}")
    if kind == "ip-asn" and not value.isdecimal():
        raise ValueError(f"Invalid ASN in {source}: {value}")
    return kind, value


def fetch(name):
    provider, sep, source = name.partition(":")
    if not sep:
        raise ValueError(f"Missing upstream provider in {name}")
    urls = {"geo": GEO_URL, "acl": ACL_URL, "ai": AI_URL}
    request = urllib.request.Request(urls[provider].format(source), headers={"User-Agent": "Altas-rule-updater/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(2_000_001)
        modified = response.headers.get("Last-Modified", "not supplied")
    if len(data) > 2_000_000:
        raise ValueError(f"Source {name} is unexpectedly large")
    text = data.decode("utf-8-sig")
    rules = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if provider == "geo":
            kind = "host-suffix" if line.startswith("+.") else "host"
            value = line[2:] if line.startswith("+.") else line
            line = f"{kind}, {value}, proxy"
        elif provider == "acl":
            parts = [part.strip() for part in line.split(",")]
            kinds = {"DOMAIN": "host", "DOMAIN-SUFFIX": "host-suffix", "DOMAIN-KEYWORD": "host-keyword"}
            if len(parts) != 2 or parts[0] not in kinds:
                raise ValueError(f"Unsupported ACL4SSR rule in {name}: {line}")
            line = f"{kinds[parts[0]]}, {parts[1]}, proxy"
        rules.append(parse_rule(line, name))
    if not rules:
        raise ValueError(f"Source {name} contains no rules")
    print(f"Source {request.full_url} retrieved {datetime.now(timezone.utc).isoformat()} "
          f"Last-Modified: {modified}; SHA-256: {hashlib.sha256(data).hexdigest()}")
    return rules


def log_upstream_versions():
    # Branch timestamps are not per-file modification dates. The raw file
    # digests logged by fetch identify the exact content checked in this run.
    branches = {
        "MetaCubeX/meta-rules-dat": "meta",
        "ACL4SSR/ACL4SSR": "master",
        "VPSDance/ai-proxy-rules": "main",
    }
    for repository, branch in branches.items():
        url = f"https://github.com/{repository}/commits/{branch}.atom"
        try:
            with urllib.request.urlopen(url, timeout=15) as response:
                feed = ET.fromstring(response.read(1_000_000))
            updated = feed.findtext("{http://www.w3.org/2005/Atom}updated")
            print(f"Upstream {repository} branch {branch} last updated: {updated or 'not supplied'}")
        except (OSError, ET.ParseError) as error:
            print(f"Upstream {repository} branch timestamp unavailable: {error}")


def remove_managed(lines, path):
    output = []
    inside = False
    for line in lines:
        if line == BEGIN:
            if inside:
                raise ValueError(f"Nested generated section in {path}")
            inside = True
        elif line == END:
            if not inside:
                raise ValueError(f"Unexpected generated section end in {path}")
            inside = False
        elif not inside:
            output.append(line)
    if inside:
        raise ValueError(f"Unclosed generated section in {path}")
    return output


def update_file(path, sections, upstream):
    lines = remove_managed(path.read_text(encoding="utf-8").splitlines(), path)
    manual = set()
    for line in lines:
        if line.strip() and not line.lstrip().startswith("#"):
            kind, value = parse_rule(line, str(path))
            manual.add((kind, value))
    positions = {}
    for section in sections:
        header = "# " + section
        found = [index for index, line in enumerate(lines) if line == header]
        if len(found) != 1:
            raise ValueError(f"Expected one {header} in {path}")
        positions[found[0]] = section
    # Also use sections with no upstream source as boundaries.
    boundaries = {index for index, line in enumerate(lines) if line.startswith("# ") and
                  index > 1 and (index == 0 or not lines[index - 1].startswith("# "))}
    seen = set(manual)
    output = []
    for index, line in enumerate(lines):
        output.append(line)
        if index not in positions:
            continue
        section = positions[index]
        end = next((i for i in sorted(boundaries) if i > index), len(lines))
        section_rules = [parse_rule(item, str(path)) for item in lines[index + 1:end]
                         if item.strip() and not item.lstrip().startswith("#")]
        policies = {item.split(",")[2].strip() for item in lines[index + 1:end]
                    if item.strip() and not item.lstrip().startswith("#")}
        if len(policies) != 1:
            raise ValueError(f"Expected one policy in {path}, section {section}: {policies}")
        policy = policies.pop()
        suffixes = [value for kind, value in section_rules if kind == "host-suffix"]
        exact_hosts = {value for kind, value in section_rules if kind == "host"}
        keywords = {value for kind, value in section_rules if kind == "host-keyword"}
        if not suffixes and not exact_hosts:
            raise ValueError(f"No curated domains in {path}, section {section}")
        generated = []
        for source in sections[section]:
            for kind, value in upstream[source]:
                allowed_domain = kind in {"host", "host-suffix"} and (
                    (kind == "host" and value in exact_hosts) or
                    any(value == suffix or value.endswith("." + suffix) for suffix in suffixes))
                allowed_music = section == "YouTubeMusic" and kind in {"host", "host-suffix"}
                allowed_grok = section == "Grok" and source == "geo:xai" and kind in {"host", "host-suffix"}
                gemini_hosts = {
                    "alkalicore-pa.clients6.google.com",
                    "geminiweb-pa.clients.google.com",
                    "geminiweb-pa.clients6.google.com",
                    "appsgenaiserver-pa.clients.google.com",
                    "appsgenaiserver-pa.clients6.google.com",
                    "appsgenaiserver-pa.googleapis.com",
                }
                gemini_suffixes = {"gemini.google", "gemini.gstatic.com"}
                allowed_gemini = section == "Gemini" and source == "geo:google-gemini" and (
                    (kind == "host" and value in gemini_hosts) or
                    (kind == "host-suffix" and value in gemini_suffixes)
                )
                allowed_keyword = kind == "host-keyword" and value in keywords
                covered = kind in {"host", "host-suffix"} and any(
                    value == suffix or value.endswith("." + suffix) for suffix in suffixes
                )
                if (allowed_domain or allowed_music or allowed_grok or allowed_gemini or allowed_keyword) and not covered and (kind, value) not in seen:
                    generated.append(f"{kind}, {value}, {policy}")
                    seen.add((kind, value))
        output.extend([BEGIN, *generated, END])
    return "\n".join(output) + "\n"


CORE_DOMAINS = {
    "AI.list": ("chatgpt.com", "openai.com", "gemini.google.com", "claude.ai",
                "grok.com", "perplexity.ai", "githubcopilot.com", "cursor.com",
                "openrouter.ai", "huggingface.co"),
    "Software.list": ("music.youtube.com", "youtube.com", "googlevideo.com", "google.com",
                      "spotify.com", "telegram.org", "x.com", "github.com",
                      "discord.com", "microsoft.com", "dropbox.com", "notion.so"),
    "China.list": ("weixin.qq.com", "alipay.com", "taobao.com", "jd.com",
                   "douyin.com", "bilibili.com", "amap.com", "baidu.com"),
}


def validate_outputs(outputs):
    config = (ROOT / "Quantumult").read_text(encoding="utf-8")
    policies = {"direct", "proxy", "reject", "reject-drop"}
    policies.update(re.findall(r"^\s*(?:static|url-latency-benchmark|available|fallback|round-robin|ssid)\s*=\s*([^,\n]+)", config, re.MULTILINE))
    policies = {policy.strip() for policy in policies}
    records = {}
    domain_rules = []
    for path, content in outputs.items():
        previous = path.read_text(encoding="utf-8")
        old_count = sum(bool(line.strip()) and not line.lstrip().startswith("#") for line in previous.splitlines())
        new_count = 0
        file_rules = []
        for line in content.splitlines():
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            kind, value = parse_rule(line, str(path))
            policy = line.split(",")[2].strip()
            if policy not in policies:
                raise ValueError(f"Unknown policy {policy} in {path}")
            key = (kind, value.lower())
            if key in records:
                raise ValueError(f"Duplicate or conflicting rule {kind}, {value} in {path} and {records[key][0]}")
            records[key] = (path.name, policy)
            file_rules.append((kind, value, policy))
            if kind in {"host", "host-suffix"}:
                domain_rules.append((path.name, kind, value, policy))
            new_count += 1
        if old_count and (new_count < min(old_count * 0.5, old_count - 20) or
                          new_count > max(old_count * 1.5, old_count + 20)):
            raise ValueError(f"Abnormal rule count in {path}: {old_count} -> {new_count}")
        for domain in CORE_DOMAINS[path.name]:
            if not any((kind == "host" and value == domain) or
                       (kind == "host-suffix" and (value == domain or domain.endswith("." + value)))
                       for kind, value, _ in file_rules):
                raise ValueError(f"Missing core domain {domain} in {path}")

    # More-specific service rules may intentionally coexist when they use the
    # same policy. Conflicting parent suffixes need explicit human review.
    suffixes = [(name, value, policy) for name, kind, value, policy in domain_rules if kind == "host-suffix"]
    for name, kind, value, policy in domain_rules:
        for parent_name, suffix, parent_policy in suffixes:
            if policy != parent_policy and (value == suffix or value.endswith("." + suffix)):
                raise ValueError(f"Conflicting domain policies: {name} {value} {policy}; "
                                 f"{parent_name} {suffix} {parent_policy}")


def write_outputs(outputs):
    """Stage all files, and restore previously replaced files on an error."""
    staged = {}
    originals = {path: path.read_bytes() for path in outputs}
    replaced = []
    try:
        for path, content in outputs.items():
            if originals[path] == content.encode("utf-8"):
                continue
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                             prefix=".rules-update-", delete=False) as temp:
                staged[path] = Path(temp.name)
                temp.write(content)
            os.chmod(staged[path], path.stat().st_mode & 0o777)
        for path, temp in staged.items():
            os.replace(temp, path)
            replaced.append(path)
            print(f"Updated {path.relative_to(ROOT)}")
    except OSError:
        for path in replaced:
            path.write_bytes(originals[path])
        raise
    finally:
        for temp in staged.values():
            temp.unlink(missing_ok=True)


def main():
    log_upstream_versions()
    sources = sorted({source for sections in SECTIONS.values() for group in sections.values() for source in group})
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        upstream = dict(zip(sources, pool.map(fetch, sources)))
    # Prepare and validate all outputs before touching any file.
    outputs = {ROOT / "rules" / name: update_file(ROOT / "rules" / name, sections, upstream)
               for name, sections in SECTIONS.items()}
    validate_outputs(outputs)
    write_outputs(outputs)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, UnicodeError) as error:
        print(f"Rule update failed: {error}", file=sys.stderr)
        sys.exit(1)

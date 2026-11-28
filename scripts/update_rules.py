#!/usr/bin/env python3
"""Synchronize selected Quantumult X rules while retaining curated rules."""

import concurrent.futures
import ipaddress
from pathlib import Path
import re
import sys
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/QuantumultX/{0}/{0}.list"
GEO_URL = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/{}.list"
ACL_URL = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Ruleset/{}.list"
BEGIN = "# BEGIN AUTO UPSTREAM"
END = "# END AUTO UPSTREAM"

# Sources are limited to the services in the manually curated sections.
SECTIONS = {
    "AI.list": {
        "ChatGPT": ("OpenAI", "geo:openai", "acl:OpenAi"),
        "Gemini": ("Gemini", "geo:google-gemini"),
        "Claude": ("Claude", "geo:anthropic"), "Grok": ("geo:xai",),
    },
    "Software.list": {
        "YouTubeMusic": ("YouTubeMusic", "acl:YouTubeMusic"),
        "YouTube": ("YouTube", "geo:youtube", "acl:YouTube"),
        "X": ("Twitter", "geo:twitter"), "Telegram": ("Telegram", "geo:telegram"),
        "Spotify": ("Spotify", "geo:spotify", "acl:Spotify"),
        "Meta": ("Facebook", "Instagram", "geo:facebook"),
        "GitHub": ("GitHub", "geo:github"), "Google": ("Google", "geo:google"),
    },
    "China.list": {
        "微信、微信支付和腾讯常用服务": ("WeChat",),
        "支付宝、淘宝、天猫和闲鱼": ("Alibaba",),
        "京东": ("JingDong",), "抖音": ("DouYin", "geo:douyin"),
        "哔哩哔哩": ("BiliBili", "geo:bilibili"),
        "高德地图、百度": ("Baidu",),
        "美团、大众点评、小红书、微博、知乎、拼多多": ("MeiTuan", "XiaoHongShu", "Weibo", "Zhihu"),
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
        ipaddress.ip_network(value, strict=True)
    if kind == "ip-asn" and not value.isdecimal():
        raise ValueError(f"Invalid ASN in {source}: {value}")
    return kind, value


def fetch(name):
    provider, sep, source = name.partition(":")
    if not sep:
        provider, source = "blackmatrix", name
    urls = {"blackmatrix": BASE_URL, "geo": GEO_URL, "acl": ACL_URL}
    request = urllib.request.Request(urls[provider].format(source), headers={"User-Agent": "Altas-rule-updater/1.0"})
    with urllib.request.urlopen(request, timeout=30) as response:
        data = response.read(2_000_001)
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
    return rules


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
    policy = "direct" if path.name == "China.list" else "proxy"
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
                allowed_music = section == "YouTubeMusic" and kind in {"host", "host-suffix", "user-agent"}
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
                allowed_telegram = section == "Telegram" and kind in {"ip-cidr", "ip6-cidr", "ip-asn"}
                covered = kind in {"host", "host-suffix"} and any(
                    value == suffix or value.endswith("." + suffix) for suffix in suffixes
                )
                if (allowed_domain or allowed_music or allowed_grok or allowed_gemini or allowed_keyword or allowed_telegram) and not covered and (kind, value) not in seen:
                    generated.append(f"{kind}, {value}, {policy}")
                    seen.add((kind, value))
        output.extend([BEGIN, *generated, END])
    return "\n".join(output) + "\n"


def main():
    sources = sorted({source for sections in SECTIONS.values() for group in sections.values() for source in group})
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        upstream = dict(zip(sources, pool.map(fetch, sources)))
    # Prepare and validate all outputs before touching any file.
    outputs = {ROOT / "rules" / name: update_file(ROOT / "rules" / name, sections, upstream)
               for name, sections in SECTIONS.items()}
    for path, content in outputs.items():
        if path.read_text(encoding="utf-8") != content:
            path.write_text(content, encoding="utf-8")
            print(f"Updated {path.relative_to(ROOT)}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, UnicodeError) as error:
        print(f"Rule update failed: {error}", file=sys.stderr)
        sys.exit(1)

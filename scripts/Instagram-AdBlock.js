/*
 * Instagram timeline response filter for Quantumult X.
 * Observation is the default. Set FILTER_ENABLED to true in a local script to
 * filter, or append #mode=filter to the script URL if the client exposes that
 * URL in $environment.sourcePath. The fragment requires device validation.
 * Only status and candidate counts are logged. Response bodies and identifiers are never logged.
 */
(function () {
  'use strict';

  // Set to true only after testing observation mode with a local script.
  var FILTER_ENABLED = false;

  function skipWhitespace(text, position) {
    while (position < text.length && /[\u0009\u000a\u000d\u0020]/.test(text[position])) {
      position += 1;
    }
    return position;
  }

  function stringEnd(text, start) {
    if (text[start] !== '"') throw new Error('Expected a JSON string');
    for (var i = start + 1; i < text.length; i += 1) {
      if (text[i] === '\\') {
        i += 1;
      } else if (text[i] === '"') {
        return i + 1;
      }
    }
    throw new Error('Unterminated JSON string');
  }

  function valueEnd(text, start) {
    var first = text[start];
    if (first === '"') return stringEnd(text, start);
    if (first !== '{' && first !== '[') {
      var end = start;
      while (end < text.length && !/[\u0009\u000a\u000d\u0020,\]}]/.test(text[end])) {
        end += 1;
      }
      if (end === start) throw new Error('Expected a JSON value');
      return end;
    }

    var stack = [];
    for (var i = start; i < text.length; i += 1) {
      var character = text[i];
      if (character === '"') {
        i = stringEnd(text, i) - 1;
      } else if (character === '{' || character === '[') {
        stack.push(character);
      } else if (character === '}' || character === ']') {
        var opening = stack.pop();
        if ((character === '}' && opening !== '{') || (character === ']' && opening !== '[')) {
          throw new Error('Mismatched JSON brackets');
        }
        if (stack.length === 0) return i + 1;
      }
    }
    throw new Error('Unterminated JSON value');
  }

  // Locate the top-level array in the original text without converting IDs to
  // JavaScript numbers. Duplicate target keys are treated as ambiguous.
  function locateFeedItems(text) {
    var position = skipWhitespace(text, 0);
    if (text[position] !== '{') throw new Error('Expected a JSON object');
    position = skipWhitespace(text, position + 1);
    var result = null;
    while (text[position] !== '}') {
      var keyEnd = stringEnd(text, position);
      var key = JSON.parse(text.slice(position, keyEnd));
      position = skipWhitespace(text, keyEnd);
      if (text[position] !== ':') throw new Error('Expected a property value');
      var start = skipWhitespace(text, position + 1);
      var end = valueEnd(text, start);
      if (key === 'feed_items') {
        if (result !== null || text[start] !== '[') throw new Error('Ambiguous feed_items');
        result = { start: start, end: end };
      }
      position = skipWhitespace(text, end);
      if (text[position] === ',') {
        position = skipWhitespace(text, position + 1);
      } else if (text[position] !== '}') {
        throw new Error('Expected an object separator');
      }
    }
    if (result === null) throw new Error('Missing feed_items');
    return result;
  }

  function locateElements(text, array) {
    var elements = [];
    var position = skipWhitespace(text, array.start + 1);
    while (text[position] !== ']') {
      var end = valueEnd(text, position);
      elements.push({ start: position, end: end });
      position = skipWhitespace(text, end);
      if (text[position] === ',') {
        position = skipWhitespace(text, position + 1);
      } else if (text[position] !== ']') {
        throw new Error('Expected an array separator');
      }
    }
    if (position + 1 !== array.end) throw new Error('Unexpected array boundary');
    return elements;
  }

  function isAdvertisement(item) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return false;
    var media = item.media_or_ad;
    if (!media || typeof media !== 'object' || Array.isArray(media)) return false;
    var injected = media.injected;
    return !!injected && typeof injected === 'object' && !Array.isArray(injected) &&
      injected.show_ad_choices === true && typeof injected.ad_id === 'string' &&
      injected.ad_id.trim().length > 0;
  }

  try {
    var requestUrl = typeof $request === 'object' && $request ? $request.url : '';
    // Diagnostic requests return untouched. Never log paths, headers, or data.
    if (typeof $response === 'undefined' && typeof requestUrl === 'string' &&
        /^https:\/\/i\.instagram\.com\/api\/v1\/feed\/(?!timeline\/)/i.test(requestUrl)) {
      console.log('Instagram AdBlock: other feed request observed');
      $done({});
      return;
    }
    if (typeof requestUrl !== 'string' ||
        !/^https:\/\/i\.instagram\.com\/api\/v1\/feed\/timeline\/(?:\?|$)/i.test(requestUrl) ||
        typeof $response !== 'object' || !$response || typeof $response.body !== 'string') {
      $done({});
      return;
    }

    console.log('Instagram AdBlock: timeline response received');
    var headers = $request.headers && typeof $request.headers === 'object' ? $request.headers : {};
    var userAgent = '';
    Object.keys(headers).some(function (key) {
      if (key.toLowerCase() !== 'user-agent' || typeof headers[key] !== 'string') return false;
      userAgent = headers[key];
      return true;
    });
    var agentHint = userAgent ? (userAgent.toLowerCase().indexOf('instagram') >= 0 ? 'present' : 'absent') : 'unknown';
    console.log('Instagram AdBlock: Instagram user-agent hint ' + agentHint);
    var body = $response.body;
    var parsed = JSON.parse(body);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || !Array.isArray(parsed.feed_items)) {
      console.log('Instagram AdBlock: unsupported response structure');
      if (parsed && parsed.status === 'fail') {
        console.log('Instagram AdBlock: response status fail');
      }
      $done({});
      return;
    }
    var array = locateFeedItems(body);
    var elements = locateElements(body, array);
    if (elements.length !== parsed.feed_items.length) throw new Error('Feed length mismatch');

    var kept = [];
    var candidates = 0;
    for (var i = 0; i < elements.length; i += 1) {
      var item = parsed.feed_items[i];
      if (!item || typeof item !== 'object' || Array.isArray(item)) {
        throw new Error('Unrecognized feed item');
      }
      if (item.media_or_ad != null &&
          (typeof item.media_or_ad !== 'object' || Array.isArray(item.media_or_ad))) {
        throw new Error('Unrecognized media item');
      }
      if (isAdvertisement(item)) {
        candidates += 1;
      } else {
        kept.push(body.slice(elements[i].start, elements[i].end));
      }
    }

    var sourcePath = typeof $environment === 'object' && $environment ? $environment.sourcePath : '';
    var filterMode = FILTER_ENABLED ||
      (typeof sourcePath === 'string' && /(?:#|&)mode=filter(?:&|$)/.test(sourcePath));
    console.log('Instagram AdBlock: mode ' + (filterMode ? 'filter' : 'observe'));
    if (!filterMode) {
      console.log('Instagram AdBlock: candidate count ' + candidates);
      $done({});
      return;
    }
    console.log('Instagram AdBlock: candidate count ' + candidates);
    if (candidates === 0) {
      $done({});
      return;
    }
    var updated = body.slice(0, array.start + 1) + kept.join(',') + body.slice(array.end - 1);
    $done({ body: updated });
  } catch (error) {
    // An unrecognized or malformed response must remain untouched.
    try {
      if (typeof console !== 'undefined' && typeof console.log === 'function') {
        console.log('Instagram AdBlock: response could not be processed');
      }
    } catch (loggingError) {
      // Logging is optional and must not prevent the original response returning.
    }
    $done({});
  }
}());

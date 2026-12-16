'use strict';

const crypto = require('crypto');

const HTML_ESCAPE_RE = /["'&<>]/;
const UNENCODED_CHARS_RE = /(?:[^\x21\x23-\x3B\x3D\x3F-\x5F\x61-\x7A\x7C\x7E]|%(?![0-9A-Fa-f]{2}))+/g;
const LONE_SURROGATES_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:[^\uD800-\uDBFF]|^)[\uDC00-\uDFFF]/g;
const ORIGIN_PREFIX_RE = /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?\/\/[^\\/?]+/;

const STATUS_TEXT = Object.freeze({
  200: 'OK',
  201: 'Created',
  202: 'Accepted',
  204: 'No Content',
  300: 'Multiple Choices',
  301: 'Moved Permanently',
  302: 'Found',
  303: 'See Other',
  304: 'Not Modified',
  307: 'Temporary Redirect',
  308: 'Permanent Redirect',
  400: 'Bad Request',
  401: 'Unauthorized',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  406: 'Not Acceptable',
  409: 'Conflict',
  413: 'Payload Too Large',
  415: 'Unsupported Media Type',
  429: 'Too Many Requests',
  500: 'Internal Server Error',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
});

function escapeHtml(raw) {
  const str = String(raw);
  const first = HTML_ESCAPE_RE.exec(str);
  if (!first) {
    return str;
  }

  let out = '';
  let lastIndex = 0;

  for (let i = first.index; i < str.length; i += 1) {
    let entity;
    switch (str.charCodeAt(i)) {
      case 34: // "
        entity = '&quot;';
        break;
      case 38: // &
        entity = '&amp;';
        break;
      case 39: // '
        entity = '&#39;';
        break;
      case 60: // <
        entity = '&lt;';
        break;
      case 62: // >
        entity = '&gt;';
        break;
      default:
        continue;
    }

    if (lastIndex !== i) {
      out += str.slice(lastIndex, i);
    }
    out += entity;
    lastIndex = i + 1;
  }

  return lastIndex !== str.length ? out + str.slice(lastIndex) : out;
}

function encodeRawUrl(value) {
  return String(value)
    .replace(LONE_SURROGATES_RE, (chunk) => {
      return chunk.length === 2 ? chunk[0] + '\uFFFD' : '\uFFFD';
    })
    .replace(UNENCODED_CHARS_RE, encodeURI);
}

function encodeRedirectTarget(rawUrl) {
  const target = String(rawUrl);
  const match = ORIGIN_PREFIX_RE.exec(target);
  const offset = match ? match[0].length + 1 : 0;
  return target.slice(0, offset) + encodeRawUrl(target.slice(offset));
}

function statusMessage(code) {
  return STATUS_TEXT[code] || String(code);
}

function parseAcceptHeader(headerValue) {
  if (!headerValue || typeof headerValue !== 'string') {
    return [{ type: '*/*', quality: 1, index: 0 }];
  }

  return headerValue
    .split(',')
    .map((entry, index) => {
      const parts = entry.trim().split(';');
      const media = parts[0].trim().toLowerCase();
      let quality = 1;
      for (let i = 1; i < parts.length; i += 1) {
        const [k, v] = parts[i].split('=');
        if (k && k.trim().toLowerCase() === 'q' && v !== undefined) {
          const parsed = Number.parseFloat(v.trim());
          if (!Number.isNaN(parsed)) {
            quality = Math.max(0, Math.min(1, parsed));
          }
        }
      }
      return { type: media, quality, index };
    })
    .filter((item) => Boolean(item.type));
}

function mediaSpecificity(candidate, accepted) {
  if (accepted === candidate) {
    return 3;
  }
  const [candType, candSub] = candidate.split('/');
  const [accType, accSub] = accepted.split('/');
  if (accSub === '*' && candType === accType) {
    return 2;
  }
  if (accepted === '*/*') {
    return 1;
  }
  if (candType === accType && candSub === accSub) {
    return 3;
  }
  return 0;
}

function negotiateMediaType(headerValue, candidates) {
  const acceptedList = parseAcceptHeader(headerValue);
  let bestCandidate = false;
  let bestQuality = 0;
  let bestSpecificity = -1;
  let bestAcceptIndex = Infinity;

  for (const cand of candidates) {
    const normalized = String(cand).toLowerCase();
    let matchedSpec = 0;
    let matchedQuality = 0;
    let matchedIndex = Infinity;

    for (const acc of acceptedList) {
      const spec = mediaSpecificity(normalized, acc.type);
      if (spec > matchedSpec || (spec === matchedSpec && spec > 0 && acc.index < matchedIndex)) {
        matchedSpec = spec;
        matchedQuality = acc.quality;
        matchedIndex = acc.index;
      }
    }

    if (matchedSpec > 0 && matchedQuality > 0) {
      if (
        matchedQuality > bestQuality ||
        (matchedQuality === bestQuality && matchedSpec > bestSpecificity) ||
        (matchedQuality === bestQuality && matchedSpec === bestSpecificity && matchedIndex < bestAcceptIndex)
      ) {
        bestQuality = matchedQuality;
        bestSpecificity = matchedSpec;
        bestAcceptIndex = matchedIndex;
        bestCandidate = cand;
      }
    }
  }
  return bestCandidate;
}

function buildEntityTag(body, options) {
  const weak = Boolean(options && options.weak);
  const buf = Buffer.isBuffer(body) ? body : Buffer.from(String(body), 'utf8');
  if (buf.length === 0) {
    return weak ? 'W/"0-2jmj7l5rSw0yVb/vlWAYkK/YBwk"' : '"0-2jmj7l5rSw0yVb/vlWAYkK/YBwk"';
  }
  const digest = crypto
    .createHash('sha256')
    .update(buf)
    .digest('base64')
    .slice(0, 27);
  const tag = '"' + buf.length.toString(16) + '-' + digest + '"';
  return weak ? 'W/' + tag : tag;
}

module.exports = {
  STATUS_TEXT,
  escapeHtml,
  encodeRawUrl,
  encodeRedirectTarget,
  statusMessage,
  parseAcceptHeader,
  negotiateMediaType,
  buildEntityTag,
};

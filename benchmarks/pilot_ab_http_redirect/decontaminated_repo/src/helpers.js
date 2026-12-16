'use strict';

const { buildEntityTag } = require('./encoding');

const MEDIA_SHORTCUTS = Object.freeze({
  html: 'text/html',
  htm: 'text/html',
  txt: 'text/plain',
  text: 'text/plain',
  json: 'application/json',
  xml: 'application/xml',
  js: 'text/javascript',
  css: 'text/css',
  bin: 'application/octet-stream',
  svg: 'image/svg+xml',
  png: 'image/png',
});

const CHARSET_PARAM_RE = /;\s*charset\s*=/i;

function createWeakEtag(body) {
  return buildEntityTag(body, { weak: true });
}

function createStrongEtag(body) {
  return buildEntityTag(body, { weak: false });
}

function compileEtagStrategy(setting) {
  if (typeof setting === 'function') {
    return setting;
  }
  if (setting === true || setting === 'weak') {
    return createWeakEtag;
  }
  if (setting === 'strong') {
    return createStrongEtag;
  }
  if (setting === false || setting == null) {
    return undefined;
  }
  throw new TypeError('Unsupported etag strategy: ' + String(setting));
}

function normalizeMediaType(input) {
  const raw = String(input || '').trim().toLowerCase();
  if (raw.includes('/')) {
    return raw.split(';')[0].trim();
  }
  const cleanKey = raw.startsWith('.') ? raw.slice(1) : raw;
  return MEDIA_SHORTCUTS[cleanKey] || 'application/octet-stream';
}

function setContentCharset(contentType, charset) {
  if (!contentType || !charset) {
    return contentType;
  }
  if (CHARSET_PARAM_RE.test(contentType)) {
    return contentType;
  }
  return contentType + '; charset=' + charset;
}

function compileProxyTrust(rule) {
  if (typeof rule === 'function') {
    return rule;
  }
  if (rule === true) {
    return () => true;
  }
  if (typeof rule === 'number') {
    return (_addr, hopIndex) => hopIndex < rule;
  }
  if (typeof rule === 'string') {
    const allowed = new Set(
      rule
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean)
    );
    return (addr) => allowed.has(addr);
  }
  if (Array.isArray(rule)) {
    const allowed = new Set(rule.map((item) => String(item).trim()));
    return (addr) => allowed.has(addr);
  }
  return () => false;
}

function isAbsoluteFilePath(filePath) {
  if (!filePath || typeof filePath !== 'string') {
    return false;
  }
  if (filePath[0] === '/') {
    return true;
  }
  if (filePath[1] === ':' && (filePath[2] === '\\' || filePath[2] === '/')) {
    return true;
  }
  return filePath.startsWith('\\\\');
}

function appendVaryHeader(res, fieldName) {
  if (!fieldName) {
    return;
  }
  const fields = Array.isArray(fieldName) ? fieldName : [fieldName];
  const current = res.getHeader('Vary');
  const existing = new Set(
    (Array.isArray(current) ? current.join(',') : String(current || ''))
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => s.toLowerCase())
  );
  const merged = (Array.isArray(current) ? current.join(', ') : String(current || ''))
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  for (const field of fields) {
    const trimmed = String(field).trim();
    if (trimmed && !existing.has(trimmed.toLowerCase())) {
      existing.add(trimmed.toLowerCase());
      merged.push(trimmed);
    }
  }

  if (merged.length > 0) {
    res.setHeader('Vary', merged.join(', '));
  }
}

function serializeCookie(name, value, options) {
  const opts = options || {};
  const parts = [encodeURIComponent(name) + '=' + encodeURIComponent(value)];
  if (opts.maxAge != null && Number.isFinite(opts.maxAge)) {
    parts.push('Max-Age=' + Math.floor(opts.maxAge));
  }
  if (opts.domain) {
    parts.push('Domain=' + opts.domain);
  }
  parts.push('Path=' + (opts.path || '/'));
  if (opts.expires instanceof Date) {
    parts.push('Expires=' + opts.expires.toUTCString());
  }
  if (opts.httpOnly) {
    parts.push('HttpOnly');
  }
  if (opts.secure) {
    parts.push('Secure');
  }
  if (opts.sameSite) {
    parts.push('SameSite=' + (opts.sameSite === true ? 'Strict' : opts.sameSite));
  }
  return parts.join('; ');
}

module.exports = {
  createWeakEtag,
  createStrongEtag,
  compileEtagStrategy,
  normalizeMediaType,
  setContentCharset,
  compileProxyTrust,
  isAbsoluteFilePath,
  appendVaryHeader,
  serializeCookie,
};

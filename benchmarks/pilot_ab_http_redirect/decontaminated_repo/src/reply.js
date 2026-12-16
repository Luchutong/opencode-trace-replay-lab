'use strict';

const fs = require('fs');
const http = require('http');
const path = require('path');
const {
  escapeHtml,
  encodeRedirectTarget,
  statusMessage,
} = require('./encoding');
const {
  appendVaryHeader,
  normalizeMediaType,
  serializeCookie,
  setContentCharset,
} = require('./helpers');

const reply = Object.create(http.ServerResponse.prototype);

reply.status = function status(code) {
  if (!Number.isInteger(code) || code < 100 || code > 599) {
    throw new RangeError('Invalid HTTP status code: ' + String(code));
  }
  this.statusCode = code;
  return this;
};

reply.setHeaderValue = function setHeaderValue(field, val) {
  if (arguments.length === 2) {
    const value = Array.isArray(val) ? val.map(String) : String(val);
    if (field.toLowerCase() === 'content-type') {
      if (Array.isArray(value)) {
        throw new TypeError('Content-Type cannot be set to an Array');
      }
      this.setHeader(field, value);
    } else {
      this.setHeader(field, value);
    }
  } else if (field && typeof field === 'object') {
    for (const key of Object.keys(field)) {
      this.setHeaderValue(key, field[key]);
    }
  }
  return this;
};

reply.getHeaderValue = function getHeaderValue(field) {
  return this.getHeader(field);
};

reply.appendHeader = function appendHeader(field, val) {
  const prev = this.getHeader(field);
  let nextVal = val;
  if (prev !== undefined) {
    nextVal = Array.isArray(prev)
      ? prev.concat(val)
      : Array.isArray(val)
        ? [prev].concat(val)
        : [prev, val];
  }
  return this.setHeaderValue(field, nextVal);
};

reply.type = function type(mediaType) {
  const resolved = normalizeMediaType(mediaType);
  return this.setHeaderValue('Content-Type', resolved);
};

reply.vary = function vary(field) {
  appendVaryHeader(this, field);
  return this;
};

reply.links = function links(map) {
  let existing = this.getHeader('Link') || '';
  if (existing) {
    existing += ', ';
  }
  const entries = Object.keys(map).map((rel) => '<' + map[rel] + '>; rel="' + rel + '"');
  return this.setHeaderValue('Link', existing + entries.join(', '));
};

reply.cookie = function cookie(name, value, options) {
  const serializedValue = typeof value === 'object' && value !== null
    ? 'j:' + JSON.stringify(value)
    : String(value);
  this.appendHeader('Set-Cookie', serializeCookie(name, serializedValue, options));
  return this;
};

reply.clearCookie = function clearCookie(name, options) {
  const clearedOpts = Object.assign({ path: '/' }, options, {
    expires: new Date(1),
    maxAge: 0,
  });
  return this.cookie(name, '', clearedOpts);
};

reply.sendStatus = function sendStatus(code) {
  const label = statusMessage(code);
  this.status(code);
  this.type('txt');
  return this.send(label);
};

reply.json = function json(payload) {
  const spaces = this.service ? this.service.get('json spaces') : undefined;
  const body = JSON.stringify(payload, null, spaces);
  if (!this.getHeader('Content-Type')) {
    this.setHeaderValue('Content-Type', 'application/json; charset=utf-8');
  }
  return this.send(body);
};

reply.send = function send(payload) {
  let chunk = payload;
  let encoding = 'utf8';
  const req = this.req;
  const service = this.service;

  if (chunk === null || chunk === undefined) {
    chunk = '';
  } else if (typeof chunk === 'boolean' || typeof chunk === 'number' || (typeof chunk === 'object' && !Buffer.isBuffer(chunk))) {
    return this.json(chunk);
  }

  if (typeof chunk === 'string') {
    const currentType = this.getHeader('Content-Type');
    if (!currentType) {
      this.setHeaderValue('Content-Type', 'text/html; charset=utf-8');
    } else if (typeof currentType === 'string') {
      this.setHeaderValue('Content-Type', setContentCharset(currentType, 'utf-8'));
    }
  } else if (Buffer.isBuffer(chunk)) {
    if (!this.getHeader('Content-Type')) {
      this.setHeaderValue('Content-Type', 'application/octet-stream');
    }
  } else if (chunk === undefined) {
    chunk = '';
  }

  const etagFn = service && service.get('etag fn');
  if (etagFn && !this.getHeader('ETag') && chunk !== undefined) {
    this.setHeaderValue('ETag', etagFn(chunk));
  }

  const byteLen = Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk, encoding);
  this.setHeaderValue('Content-Length', byteLen);

  if (this.statusCode === 204 || this.statusCode === 304) {
    this.removeHeader('Content-Type');
    this.removeHeader('Content-Length');
    this.removeHeader('Transfer-Encoding');
    chunk = '';
  }

  if (req && req.method === 'HEAD') {
    this.end();
  } else {
    this.end(chunk, Buffer.isBuffer(chunk) ? undefined : encoding);
  }
  return this;
};

reply.negotiate = function negotiate(handlers) {
  const req = this.req;
  const fallback = handlers.default;
  const mediaKeys = Object.keys(handlers).filter((key) => key !== 'default');
  const chosen = mediaKeys.length > 0 && req ? req.accepts(mediaKeys) : false;

  this.vary('Accept');

  if (chosen && Object.prototype.hasOwnProperty.call(handlers, chosen)) {
    this.setHeaderValue('Content-Type', normalizeMediaType(chosen));
    handlers[chosen](req, this);
  } else if (typeof fallback === 'function') {
    fallback(req, this);
  } else {
    const err = new Error('Not Acceptable');
    err.statusCode = 406;
    err.types = mediaKeys.map(normalizeMediaType);
    if (typeof this.next === 'function') {
      this.next(err);
    } else {
      this.sendStatus(406);
    }
  }
  return this;
};

/**
 * Set the Location response header after percent-encoding control and unsafe characters.
 */
reply.setLocation = function setLocation(targetUrl) {
  const destination = targetUrl == null || targetUrl === '' ? '/' : String(targetUrl);
  const encoded = encodeRedirectTarget(destination);
  return this.setHeaderValue('Location', encoded);
};

/**
 * Respond with an HTTP redirect to targetUrl (default status 302).
 * Uses content negotiation to send a plain-text or HTML anchor fallback body.
 */
reply.redirect = function redirect(statusOrUrl, maybeUrl) {
  let statusCode = 302;
  let destination = statusOrUrl;

  if (arguments.length === 2) {
    if (typeof statusOrUrl === 'number') {
      statusCode = statusOrUrl;
      destination = maybeUrl;
    } else {
      throw new TypeError('reply.redirect(status, url) expects a numeric status first');
    }
  }

  const location = this.setLocation(destination).getHeaderValue('Location');
  const label = statusMessage(statusCode);
  let body = '';

  this.negotiate({
    text() {
      body = label + ': ' + location;
    },

    html() {
      const escaped = escapeHtml(location);
      body = '<p>' + label + ': <a href="' + escaped + '">' + escaped + '</a></p>';
    },

    default() {
      body = '';
    },
  });

  this.status(statusCode);
  this.setHeaderValue('Content-Length', Buffer.byteLength(body));

  if (this.req && this.req.method === 'HEAD') {
    this.end();
  } else {
    this.end(body);
  }
  return this;
};

/**
 * Read a static asset strictly confined beneath options.root without following symlinks.
 */
reply.sendStaticFile = function sendStaticFile(relativePath, options, callback) {
  const opts = options || {};
  const done = typeof callback === 'function' ? callback : () => {};
  if (!opts.root || typeof opts.root !== 'string') {
    done(new TypeError('options.root directory is required'));
    return;
  }

  const rootDir = fs.realpathSync(path.resolve(opts.root));
  const rawRel = String(relativePath || '');
  const segments = rawRel.split(/[/\\]+/).filter(Boolean);
  if (segments.some((seg) => seg === '.' || seg === '..')) {
    this.sendStatus(403);
    done(null);
    return;
  }
  const candidate = path.join(rootDir, ...segments);
  const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);

  fs.open(candidate, openFlags, (openErr, fd) => {
    if (openErr) {
      const code = openErr.code === 'ELOOP' || openErr.code === 'EACCES' ? 403 : openErr.code === 'ENOENT' ? 404 : 500;
      this.sendStatus(code);
      done(openErr);
      return;
    }
    fs.readFile(fd, (readErr, data) => {
      fs.close(fd, () => {});
      if (readErr) {
        this.sendStatus(500);
        done(readErr);
        return;
      }
      this.type(path.extname(candidate) || 'bin');
      this.send(data);
      done(null);
    });
  });
};

reply.render = function render(templateName, locals, callback) {
  const service = this.service;
  const done = typeof locals === 'function' ? locals : callback;
  const context = Object.create(null);
  const sources = [
    service ? service.locals : null,
    this.locals || null,
    typeof locals === 'object' && locals !== null ? locals : null,
  ];
  for (const src of sources) {
    if (!src) continue;
    for (const key of Object.keys(src)) {
      if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;
      context[key] = src[key];
    }
  }

  const finish = done || ((err, html) => {
    if (err) {
      if (typeof this.next === 'function') {
        this.next(err);
      } else {
        this.sendStatus(500);
      }
      return;
    }
    this.send(html);
  });

  if (!service) {
    finish(new Error('No service instance bound to reply'));
    return;
  }
  service.render(templateName, context, finish);
};

module.exports = reply;

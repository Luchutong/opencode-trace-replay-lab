'use strict';

const http = require('http');
const { negotiateMediaType } = require('./encoding');
const { normalizeMediaType } = require('./helpers');

const incoming = Object.create(http.IncomingMessage.prototype);

incoming.getHeader = function getHeader(fieldName) {
  if (!fieldName || typeof fieldName !== 'string') {
    throw new TypeError('Header name must be a non-empty string');
  }
  const key = fieldName.toLowerCase();
  if (key === 'referer' || key === 'referrer') {
    return this.headers.referrer || this.headers.referer;
  }
  return this.headers[key];
};

incoming.accepts = function accepts(types) {
  const list = Array.isArray(types) ? types : Array.from(arguments);
  if (list.length === 0) {
    return this.getHeader('Accept') || '*/*';
  }
  const normalized = list.map((item) => normalizeMediaType(item));
  const matched = negotiateMediaType(this.getHeader('Accept'), normalized);
  if (!matched) {
    return false;
  }
  const idx = normalized.indexOf(matched);
  return idx >= 0 ? list[idx] : matched;
};

incoming.isType = function isType(expected) {
  const header = this.getHeader('Content-Type');
  if (!header) {
    return false;
  }
  const actual = header.split(';')[0].trim().toLowerCase();
  const candidates = Array.isArray(expected) ? expected : Array.from(arguments);
  for (const cand of candidates) {
    const target = normalizeMediaType(cand);
    if (actual === target) {
      return cand;
    }
  }
  return false;
};

Object.defineProperty(incoming, 'protocol', {
  configurable: true,
  enumerable: true,
  get() {
    const baseProto = this.socket && this.socket.encrypted ? 'https' : 'http';
    const trustFn = this.service && this.service.get('trust proxy fn');
    const remoteAddr = this.socket ? this.socket.remoteAddress : '';
    if (!trustFn || !trustFn(remoteAddr, 0)) {
      return baseProto;
    }
    const forwarded = this.getHeader('X-Forwarded-Proto') || baseProto;
    const commaIdx = forwarded.indexOf(',');
    return (commaIdx !== -1 ? forwarded.slice(0, commaIdx) : forwarded).trim();
  },
});

Object.defineProperty(incoming, 'secure', {
  configurable: true,
  enumerable: true,
  get() {
    return this.protocol === 'https';
  },
});

Object.defineProperty(incoming, 'ips', {
  configurable: true,
  enumerable: true,
  get() {
    const trustFn = this.service && this.service.get('trust proxy fn');
    const remoteAddr = (this.socket && this.socket.remoteAddress) || '';
    if (!trustFn || !trustFn(remoteAddr, 0)) {
      return [];
    }
    const raw = this.getHeader('X-Forwarded-For') || '';
    const chain = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    chain.push(remoteAddr);

    const trusted = [];
    for (let i = chain.length - 1; i >= 0; i -= 1) {
      trusted.push(chain[i]);
      if (!trustFn(chain[i], chain.length - 1 - i)) {
        break;
      }
    }
    return trusted.reverse();
  },
});

Object.defineProperty(incoming, 'ip', {
  configurable: true,
  enumerable: true,
  get() {
    const chain = this.ips;
    if (chain.length > 0) {
      return chain[0];
    }
    return (this.socket && this.socket.remoteAddress) || '';
  },
});

Object.defineProperty(incoming, 'hostname', {
  configurable: true,
  enumerable: true,
  get() {
    const trustFn = this.service && this.service.get('trust proxy fn');
    const remoteAddr = (this.socket && this.socket.remoteAddress) || '';
    let host = this.getHeader('X-Forwarded-Host');
    if (!host || !trustFn || !trustFn(remoteAddr, 0)) {
      host = this.getHeader('Host');
    } else if (host.includes(',')) {
      host = host.slice(0, host.indexOf(',')).trim();
    }
    if (!host) {
      return undefined;
    }
    const offset = host[0] === '[' ? host.indexOf(']') + 1 : 0;
    const portIndex = host.indexOf(':', offset);
    return portIndex !== -1 ? host.slice(0, portIndex) : host;
  },
});

module.exports = incoming;

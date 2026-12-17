'use strict';

const BASE_OPTIONS = Object.freeze({
  method: 'GET',
  timeoutMs: 10000,
  maxResponseBytes: 2 * 1024 * 1024,
  responseType: 'json',
  headers: Object.freeze({
    Accept: 'application/json',
  }),
});

const BLOCKED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function clonePlainObject(source) {
  const out = Object.create(null);
  if (!source || typeof source !== 'object') {
    return out;
  }
  for (const key of Object.keys(source)) {
    if (!BLOCKED_KEYS.has(key)) {
      out[key] = source[key];
    }
  }
  return out;
}

function mergeOptions(baseOpts, callOpts) {
  const base = baseOpts || {};
  const call = callOpts || {};
  const headers = {
    ...clonePlainObject(BASE_OPTIONS.headers),
    ...clonePlainObject(base.headers),
    ...clonePlainObject(call.headers),
  };
  return {
    method: String(call.method || base.method || BASE_OPTIONS.method).toUpperCase(),
    url: call.url !== undefined ? call.url : (base.url || ''),
    params: call.params !== undefined ? call.params : base.params,
    body: call.body !== undefined ? call.body : base.body,
    timeoutMs: call.timeoutMs !== undefined ? call.timeoutMs : (base.timeoutMs ?? BASE_OPTIONS.timeoutMs),
    maxResponseBytes:
      call.maxResponseBytes !== undefined
        ? call.maxResponseBytes
        : (base.maxResponseBytes ?? BASE_OPTIONS.maxResponseBytes),
    responseType: call.responseType || base.responseType || BASE_OPTIONS.responseType,
    fetchImpl: call.fetchImpl || base.fetchImpl || null,
    headers,
  };
}

module.exports = { BASE_OPTIONS, mergeOptions };

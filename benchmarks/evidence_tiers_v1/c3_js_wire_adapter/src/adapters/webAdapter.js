'use strict';

const { WireClientError } = require('../errors');
const { buildTargetUrl } = require('../url');

function serializeBody(body, headers) {
  if (body === undefined || body === null) {
    return undefined;
  }
  if (typeof body === 'string' || Buffer.isBuffer(body) || body instanceof Uint8Array) {
    return body;
  }
  if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
    headers['Content-Type'] = 'application/json';
  }
  return JSON.stringify(body);
}

async function readBoundedBytes(response, maxBytes, options) {
  const numericLimit = Number(maxBytes);
  const limit = Number.isFinite(numericLimit) && numericLimit > 0 ? numericLimit : 2 * 1024 * 1024;
  if (response.headers && typeof response.headers.get === 'function') {
    const rawLen = response.headers.get('content-length');
    const declared = rawLen !== null && rawLen !== undefined ? Number(rawLen) : NaN;
    if (Number.isFinite(declared) && declared > limit) {
      if (response.body && typeof response.body.cancel === 'function') {
        await response.body.cancel();
      }
      throw new WireClientError('Response exceeded maxResponseBytes', 'WIRE_BODY_TOO_LARGE', options);
    }
  }

  if (response.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        const buf = Buffer.from(value);
        total += buf.length;
        if (total > limit) {
          await reader.cancel();
          throw new WireClientError('Response exceeded maxResponseBytes', 'WIRE_BODY_TOO_LARGE', options);
        }
        chunks.push(buf);
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, total);
  }

  if (typeof response.arrayBuffer === 'function') {
    const raw = Buffer.from(await response.arrayBuffer());
    if (raw.length > limit) {
      throw new WireClientError('Response exceeded maxResponseBytes', 'WIRE_BODY_TOO_LARGE', options);
    }
    return raw;
  }

  const text = await response.text();
  const raw = Buffer.from(String(text || ''), 'utf8');
  if (raw.length > limit) {
    throw new WireClientError('Response exceeded maxResponseBytes', 'WIRE_BODY_TOO_LARGE', options);
  }
  return raw;
}

async function parseResponseBody(response, options) {
  const raw = await readBoundedBytes(response, options.maxResponseBytes, options);
  if (options.responseType === 'arraybuffer') {
    return raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength);
  }
  const text = raw.toString('utf8');
  if (options.responseType === 'text') {
    return text;
  }
  if (!text) {
    return null;
  }
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/**
 * Execute an HTTP request using the configured Fetch-compatible runtime function.
 */
async function executeWebRequest(options) {
  const fetchFn = options.fetchImpl || globalThis.fetch;
  if (typeof fetchFn !== 'function') {
    throw new WireClientError('No fetch implementation available', 'WIRE_MISSING_RUNTIME', options);
  }

  const targetUrl = buildTargetUrl(options.url, options.params);
  const headers = { ...(options.headers || {}) };
  const body = options.method === 'GET' || options.method === 'HEAD'
    ? undefined
    : serializeBody(options.body, headers);

  const controller = new AbortController();
  const timeoutMs = Number(options.timeoutMs || 0);
  const timer = timeoutMs > 0 ? setTimeout(() => controller.abort(), timeoutMs) : null;

  const init = {
    method: options.method,
    headers,
    body,
    signal: controller.signal,
  };

  try {
    const response = await fetchFn(targetUrl, init);
    const data = await parseResponseBody(response, options);
    const responseHeaders = Object.create(null);
    if (response.headers && typeof response.headers.forEach === 'function') {
      response.headers.forEach((value, key) => {
        responseHeaders[key.toLowerCase()] = value;
      });
    }
    const result = {
      status: response.status,
      ok: response.ok,
      url: response.url || targetUrl,
      headers: responseHeaders,
      data,
    };
    if (!response.ok) {
      throw new WireClientError(
        `Request failed with status ${response.status}`,
        'WIRE_HTTP_STATUS',
        options,
        result,
      );
    }
    return result;
  } catch (err) {
    if (err instanceof WireClientError) {
      throw err;
    }
    if (err && err.name === 'AbortError') {
      throw new WireClientError('Request timed out', 'WIRE_ABORTED', options);
    }
    throw new WireClientError(err ? err.message : 'Network error', 'WIRE_TRANSPORT', options);
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

module.exports = { executeWebRequest };

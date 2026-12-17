'use strict';

function buildTargetUrl(rawUrl, params) {
  let resolved;
  try {
    resolved = new URL(String(rawUrl || ''));
  } catch {
    throw new Error('A valid absolute HTTP(S) URL is required');
  }

  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    throw new Error('Unsupported URL protocol: ' + resolved.protocol);
  }

  if (params && typeof params === 'object') {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null) {
        resolved.searchParams.set(k, String(v));
      }
    }
  }
  return resolved.toString();
}

module.exports = { buildTargetUrl };

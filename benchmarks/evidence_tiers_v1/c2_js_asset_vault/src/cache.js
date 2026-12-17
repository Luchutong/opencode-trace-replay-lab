'use strict';

function buildCacheControl(options) {
  const opts = options || {};
  const directives = [];
  if (opts.isPrivate) {
    directives.push('private');
  } else {
    directives.push('public');
  }
  const maxAge = Number.isInteger(opts.maxAgeSeconds) && opts.maxAgeSeconds >= 0
    ? opts.maxAgeSeconds
    : 300;
  directives.push(`max-age=${maxAge}`);
  if (opts.immutable) {
    directives.push('immutable');
  }
  return directives.join(', ');
}

module.exports = { buildCacheControl };

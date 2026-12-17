'use strict';

function buildWeakEtag(stats) {
  const mtimeHex = Math.floor(stats.mtimeMs).toString(16);
  const sizeHex = Number(stats.size).toString(16);
  return `W/"${sizeHex}-${mtimeHex}"`;
}

function matchesIfNoneMatch(headerValue, currentEtag) {
  if (!headerValue || typeof headerValue !== 'string') {
    return false;
  }
  const tokens = headerValue.split(',').map((item) => item.trim()).filter(Boolean);
  if (tokens.includes('*')) {
    return true;
  }
  const stripWeak = (tag) => (tag.startsWith('W/') ? tag.slice(2) : tag);
  const normalizedTarget = stripWeak(currentEtag);
  return tokens.some((token) => stripWeak(token) === normalizedTarget);
}

module.exports = { buildWeakEtag, matchesIfNoneMatch };

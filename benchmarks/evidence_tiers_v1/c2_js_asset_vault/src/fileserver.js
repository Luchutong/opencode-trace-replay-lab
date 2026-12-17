'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { lookupMime } = require('./mime');
const { buildWeakEtag, matchesIfNoneMatch } = require('./etag');
const { parseByteRange } = require('./range');
const { buildCacheControl } = require('./cache');

const MAX_ASSET_BYTES = 10 * 1024 * 1024;

function readBoundedFd(fd, maxBytes) {
  const chunks = [];
  let total = 0;
  const buf = Buffer.allocUnsafe(64 * 1024);
  while (true) {
    const remaining = maxBytes - total + 1;
    const toRead = Math.min(buf.length, remaining);
    const n = fs.readSync(fd, buf, 0, toRead, null);
    if (n === 0) {
      break;
    }
    total += n;
    if (total > maxBytes) {
      return null;
    }
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  return Buffer.concat(chunks, total);
}

function splitRelativeSegments(rawPath) {
  const text = String(rawPath || '').replace(/\0/g, '');
  const parts = text.split(/[/\\]+/).filter(Boolean);
  for (const seg of parts) {
    if (seg === '.' || seg === '..') {
      return null;
    }
  }
  return parts;
}

/**
 * Open and read an asset under options.root and return response metadata and payload.
 */
function readAsset(relativePath, options) {
  const opts = options || {};
  if (!opts.root || typeof opts.root !== 'string') {
    throw new Error('options.root is required');
  }
  const rootDir = fs.realpathSync(path.resolve(opts.root));
  const segments = splitRelativeSegments(relativePath);
  if (segments === null || segments.length === 0) {
    return { status: 403, headers: {}, body: Buffer.from('Forbidden') };
  }

  const candidate = path.join(rootDir, ...segments);
  const openFlags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW || 0) |
    (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(candidate, openFlags);
    const stats = fs.fstatSync(fd);
    if (!stats.isFile()) {
      return { status: 403, headers: {}, body: Buffer.from('Forbidden') };
    }
    const maxBytes = Number(opts.maxBytes) > 0 ? Number(opts.maxBytes) : MAX_ASSET_BYTES;
    if (stats.size > maxBytes) {
      return { status: 413, headers: {}, body: Buffer.from('Payload Too Large') };
    }

    const etag = buildWeakEtag(stats);
    const baseHeaders = {
      'Content-Type': lookupMime(candidate),
      'Cache-Control': buildCacheControl(opts),
      ETag: etag,
      'Accept-Ranges': 'bytes',
    };

    if (matchesIfNoneMatch(opts.ifNoneMatch, etag)) {
      return { status: 304, headers: baseHeaders, body: Buffer.alloc(0) };
    }

    const data = readBoundedFd(fd, maxBytes);
    if (data === null) {
      return { status: 413, headers: {}, body: Buffer.from('Payload Too Large') };
    }
    const range = parseByteRange(opts.rangeHeader, data.length);
    if (range) {
      const slice = data.subarray(range.start, range.end + 1);
      return {
        status: 206,
        headers: {
          ...baseHeaders,
          'Content-Range': `bytes ${range.start}-${range.end}/${data.length}`,
          'Content-Length': String(slice.length),
        },
        body: slice,
      };
    }

    return {
      status: 200,
      headers: {
        ...baseHeaders,
        'Content-Length': String(data.length),
      },
      body: data,
    };
  } catch (err) {
    const status = err && err.code === 'ENOENT' ? 404 : 403;
    return { status, headers: {}, body: Buffer.from(status === 404 ? 'Not Found' : 'Forbidden') };
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

function serveAsset(req, res, options) {
  const urlPath = (req.url || '/').split('?')[0];
  let decoded;
  try {
    decoded = decodeURIComponent(urlPath);
  } catch {
    res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Bad Request');
    return;
  }
  const result = readAsset(decoded, {
    ...options,
    ifNoneMatch: req.headers['if-none-match'],
    rangeHeader: req.headers.range,
  });
  res.writeHead(result.status, result.headers);
  res.end(result.body);
}

module.exports = { splitRelativeSegments, readAsset, serveAsset };

# Asset Vault Architecture

`assetvault` provides modular static-asset primitives:

- `src/mime.js`: Extension-to-MIME lookup table and UTF-8 charset appending.
- `src/etag.js`: Metadata-based weak ETag formatting and `If-None-Match` parsing.
- `src/range.js`: Single-range HTTP `Range: bytes=start-end` parser.
- `src/cache.js`: `Cache-Control` directive builder and freshness comparison.
- `src/fileserver.js`: Relative path resolution, descriptor opening, and bounded buffered response assembly.

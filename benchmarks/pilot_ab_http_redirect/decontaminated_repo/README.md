# relaykit-http

`relaykit-http` is a compact Node.js HTTP routing and response layer used by internal web services. It extends `http.IncomingMessage` and `http.ServerResponse` prototypes with lightweight helpers for route matching, content negotiation, cookie serialization, redirects, and template rendering.

## Layout

- `index.js` — factory entry point (`createService`, `Router`, `queryMiddleware`)
- `src/app.js` — service container, configuration map, middleware mounting, and request dispatch
- `src/reply.js` — HTTP response helpers (`status`, `setHeaderValue`, `send`, `json`, `negotiate`, `setLocation`, `redirect`, `cookie`, `render`)
- `src/incoming.js` — HTTP request helpers (`getHeader`, `accepts`, `ip`, `ips`, `hostname`, `protocol`)
- `src/encoding.js` — URI encoding, HTML entity escaping, status text map, and Accept-header negotiation
- `src/helpers.js` — proxy-trust rules, media-type normalization, charset helpers, and ETag builders
- `src/router.js`, `src/route.js`, `src/layer.js` — linear path/method router
- `src/views.js` — template engine registry
- `src/middleware/` — built-in context initializer and query-string parser

See `docs/http-lifecycle.md` for details on request/reply lifecycle, proxy trust settings, and redirect formatting.

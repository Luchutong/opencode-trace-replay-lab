# HTTP Request & Reply Lifecycle

## Request Initialization

Every incoming request passes through `src/middleware/query.js` and `src/middleware/context.js` before reaching application routes. The context middleware binds the shared `Incoming` and `Reply` prototypes onto the Node.js `http` objects and exposes `req.reply` and `reply.req`.

## Proxy Trust Configuration

Services running behind reverse proxies can configure `trust proxy` via `app.set('trust proxy', rule)` using a boolean, hop count, literal proxy IP address list, or predicate function compiled by `src/helpers.js`. When disabled (the default), `req.ip` and `req.protocol` reflect the direct TCP socket rather than `X-Forwarded-*` headers.

## Content Negotiation & Redirects

`reply.negotiate(handlers)` inspects the client's `Accept` header using the quality-value parser in `src/encoding.js` and invokes the best-matching handler (or `default` when no media type matches).

`reply.redirect([status], targetUrl)` sets the `Location` header via `reply.setLocation(targetUrl)` and uses `reply.negotiate` to emit a short fallback body for `text/plain` and `text/html` clients when the method is not `HEAD`. The special token `'back'` resolves to the request's `Referer` header, defaulting to `'/'` when absent.

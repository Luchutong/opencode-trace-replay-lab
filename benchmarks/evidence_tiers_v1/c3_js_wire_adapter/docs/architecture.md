# Wire Client Architecture

`wireclient` separates request preparation from runtime transport invocation:

- `src/config.js`: Base request options (`timeoutMs`, `maxResponseBytes`, `headers`, `responseType`) and prototype-safe option merging.
- `src/hooks.js`: Ordered pre-request and post-response `HookPipeline`.
- `src/errors.js`: Structured `WireClientError` wrapping transport, timeout, size-limit, and HTTP status failures.
- `src/url.js`: Absolute HTTP(S) URL validation and query parameter serialization.
- `src/adapters/webAdapter.js`: Runtime `fetch` adapter executing normalized request options with timeout abort and bounded response buffering.
- `src/client.js`: High-level `WireClient` entry point orchestrating option merging, hooks, and adapter dispatch.

# Egress Client Architecture

`egresskit` routes signed outbound webhook payloads through six modules:

- `egresskit/models.py`: Dataclasses for `EndpointConfig`, `HttpRequest`, and `HttpResponse`.
- `egresskit/headers.py`: Case-insensitive `HeaderStore` rejecting CR, LF, and NUL control characters.
- `egresskit/signer.py`: HMAC-SHA256 payload signer and constant-time verifier.
- `egresskit/retry.py`: Capped exponential backoff calculator honoring `Retry-After` headers.
- `egresskit/transport.py`: `HttpTransport` executing requests via `http.client` with bounded response reads.
- `egresskit/client.py`: High-level `WebhookClient` combining signing, retry scheduling, and transport execution.

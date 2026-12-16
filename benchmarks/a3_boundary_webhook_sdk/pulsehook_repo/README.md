# PulseHook

PulseHook is an outbound HTTP and webhook delivery SDK for Python 3.10 and later.
It provides endpoint profiles, optional HMAC signing, configurable retries,
connection reuse, and delivery metrics.

Create an `EndpointProfile` with the destination URL and pass it to
`DeliveryClient.deliver` with a byte payload. Use `DeliveryClient.send` with an
`OutboundRequest` for direct HTTP delivery. Clients can be used as context
managers to close their idle connections.

See [Delivery architecture](docs/delivery-architecture.md) for the request lifecycle.

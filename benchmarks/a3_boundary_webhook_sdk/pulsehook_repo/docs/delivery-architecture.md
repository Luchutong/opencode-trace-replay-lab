# Delivery architecture

The client combines endpoint defaults with per-delivery headers. For a signed
profile, each attempt adds `X-Pulse-Timestamp` and `X-Pulse-Signature`. The
signature is HMAC-SHA256 over the timestamp, a period, and the payload bytes.
Verification compares the signature and checks the timestamp against a replay window.

The dispatcher validates the URL before acquiring a connection. The pool keys
idle connections by scheme, host, and port. An attempt uses a connection
exclusively until the response body is read. The pool retains a bounded number of
idle connections and closes connections that cannot be reused.

A redirect resolves its destination relative to the current URL and counts
toward the redirect limit. Status 303 changes the method to GET, as do status
301 and 302 for POST. The dispatcher clears the entity headers and body for
these rewrites. Status 307 and 308 keep the method and body. Each followed
redirect is recorded in the delivery response.

The client schedules another attempt for configured response statuses and
transport failures. It applies jitter to capped exponential backoff and honors
a valid `Retry-After` within the configured delay limit. Delivery metrics record
each attempt under the original destination host.

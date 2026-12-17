# Ingress Policy Architecture

`ingresspolicy` evaluates incoming HTTP request metadata before forwarding to application handlers:

- `include/ingresspolicy.h`: Data structures for parsed IPv4 addresses, CIDR subnets, request context, and policy decisions.
- `src/cidr.c`: Strict IPv4 dotted-quad parser and CIDR prefix matching helpers.
- `src/ratelimit.c`: Fixed-window per-IP request counter ring table; callers reset windows via `ipol_limiter_reset`, and full tables evict the oldest bucket in FIFO order.
- `src/policy.c`: Client IP extraction, administrative subnet allowlist evaluation, and combined request admission check.

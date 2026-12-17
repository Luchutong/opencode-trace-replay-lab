import time

from .models import EndpointConfig, HttpRequest, HttpResponse, TransportError
from .retry import BackoffPolicy
from .signer import PayloadSigner
from .transport import HttpTransport


class WebhookClient:
    """High-level client combining payload signing, retries, and HTTP transport."""

    def __init__(
        self,
        transport: HttpTransport | None = None,
        backoff: BackoffPolicy | None = None,
    ) -> None:
        self._transport = transport or HttpTransport()
        self._backoff = backoff or BackoffPolicy()

    def post_event(
        self,
        endpoint: EndpointConfig,
        payload: bytes,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        headers = dict(extra_headers or {})
        headers.setdefault("Content-Type", "application/json")
        if endpoint.bearer_token:
            headers["Authorization"] = f"Bearer {endpoint.bearer_token}"

        signer = PayloadSigner(endpoint.signing_secret) if endpoint.signing_secret else None
        for attempt in range(1, self._backoff.max_attempts + 1):
            attempt_headers = dict(headers)
            if signer is not None:
                attempt_headers.update(signer.sign(payload))
            req = HttpRequest(url=endpoint.url, method="POST", headers=attempt_headers, body=payload)
            try:
                resp = self._transport.send(
                    req,
                    timeout=endpoint.timeout_seconds,
                )
            except TransportError as exc:
                delay = self._backoff.compute_delay(attempt) if exc.retryable else None
                if delay is None:
                    raise
                time.sleep(delay)
                continue

            if resp.status in self._backoff.retry_statuses:
                delay = self._backoff.compute_delay(attempt, retry_after=resp.headers.get("retry-after"))
                if delay is not None:
                    time.sleep(delay)
                    continue
            return resp
        raise TransportError("Retry attempts exhausted", endpoint.url)

import time
from collections.abc import Mapping
from urllib.parse import urlsplit

from .dispatcher import HttpDispatcher
from .headers import HeaderMap
from .metrics import DeliveryMetrics
from .models import DeliveryError, DeliveryResponse, EndpointProfile, OutboundRequest
from .retry import RetryPolicy
from .signature import WebhookSigner


class DeliveryClient:
    """Deliver outbound HTTP and signed webhooks."""

    def __init__(
        self, *, retry_policy: RetryPolicy | None = None,
        metrics: DeliveryMetrics | None = None,
    ):
        self._dispatcher = HttpDispatcher()
        self.retry_policy = retry_policy if retry_policy is not None else RetryPolicy()
        self.metrics = metrics if metrics is not None else DeliveryMetrics()

    def __enter__(self) -> "DeliveryClient":
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()

    def close(self) -> None:
        self._dispatcher.close()

    def deliver(
        self, endpoint: EndpointProfile, body: bytes, *,
        headers: Mapping[str, str] | None = None,
    ) -> DeliveryResponse:
        defaults = HeaderMap(endpoint.default_headers)
        for name, value in (
            ("Authorization", endpoint.authorization),
            ("X-Webhook-Token", endpoint.webhook_token),
            ("Cookie", endpoint.cookie),
        ):
            if value is not None:
                defaults[name] = value
        if headers is not None:
            defaults.update(headers)
        signer = WebhookSigner(endpoint.signing_secret) if endpoint.signing_secret is not None else None
        request = OutboundRequest(endpoint.url, "POST", defaults, body)
        return self._deliver(
            request, max_redirects=endpoint.max_redirects, timeout=endpoint.timeout, signer=signer,
        )

    def send(
        self, request: OutboundRequest, *,
        max_redirects: int | None = None, timeout: float | None = None,
    ) -> DeliveryResponse:
        return self._deliver(request, max_redirects=max_redirects, timeout=timeout)

    def _deliver(
        self, request: OutboundRequest, *, max_redirects: int | None,
        timeout: float | None, signer: WebhookSigner | None = None,
    ) -> DeliveryResponse:
        try:
            host = urlsplit(request.url).hostname or ""
        except ValueError:
            host = ""
        headers = HeaderMap(request.headers)
        for attempt in range(1, self.retry_policy.max_attempts + 1):
            if signer is not None:
                headers.update(signer.sign(request.body if request.body is not None else b""))
            current = OutboundRequest(request.url, request.method, headers, request.body)
            started = time.monotonic()
            try:
                response = self._dispatcher.send(current, max_redirects=max_redirects, timeout=timeout)
            except DeliveryError as error:
                self.metrics.record(
                    host, status=None, redirect_hops=len(error.history),
                    latency=time.monotonic() - started,
                )
                delay = self.retry_policy.delay(attempt) if error.retryable else None
                if delay is None:
                    raise
            else:
                self.metrics.record(
                    host, status=response.status, redirect_hops=len(response.history),
                    latency=time.monotonic() - started,
                )
                delay = None
                if response.status in self.retry_policy.retry_statuses:
                    delay = self.retry_policy.delay(attempt, retry_after=response.retry_after)
                if delay is None:
                    return response
            time.sleep(delay)

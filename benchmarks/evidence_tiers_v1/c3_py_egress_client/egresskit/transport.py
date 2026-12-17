import http.client
import ssl
from urllib.parse import SplitResult, urlsplit

from .headers import HeaderStore
from .models import HttpRequest, HttpResponse, TransportError

_MAX_RESPONSE_BYTES = 4 * 1024 * 1024


def _parse_http_url(url: str) -> tuple[SplitResult, int]:
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise TransportError("URL could not be parsed", url) from exc
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TransportError("URL must use http or https with a valid host", url)
    try:
        raw_port = parts.port
    except ValueError as exc:
        raise TransportError("URL contains an invalid port", url) from exc
    if raw_port == 0:
        raise TransportError("URL contains an invalid port", url)
    port = raw_port if raw_port is not None else (443 if parts.scheme == "https" else 80)
    return parts, port


class HttpTransport:
    """HTTP/1.1 transport with default TLS verification for HTTPS endpoints."""

    def __init__(self, *, ssl_context: ssl.SSLContext | None = None, connection_factory=None) -> None:
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._connection_factory = connection_factory

    def _open_connection(self, parts: SplitResult, port: int, timeout: float) -> http.client.HTTPConnection:
        host = parts.hostname or ""
        if self._connection_factory is not None:
            return self._connection_factory(parts.scheme, host, port, timeout)
        if parts.scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=self._ssl_context)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def send(
        self,
        request: HttpRequest,
        *,
        timeout: float = 10.0,
    ) -> HttpResponse:
        """Execute an outbound HTTP/1.1 request and return the parsed response."""
        parts, port = _parse_http_url(request.url)
        method = request.method.upper()
        headers = HeaderStore({"User-Agent": "egresskit/0.2.1"})
        for k, v in request.headers.items():
            headers[k] = v

        target = parts.path or "/"
        if parts.query:
            target = f"{target}?{parts.query}"

        conn = self._open_connection(parts, port, timeout)
        try:
            conn.request(method, target, body=request.body, headers=headers.as_dict())
            resp = conn.getresponse()
            raw_headers = {k.lower(): v for k, v in resp.getheaders()}
            data = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(data) > _MAX_RESPONSE_BYTES:
                raise TransportError("Response exceeded maximum allowed size", request.url)
            return HttpResponse(
                status=resp.status,
                url=request.url,
                headers=raw_headers,
                body=data,
            )
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(str(exc), request.url, retryable=True) from exc
        finally:
            conn.close()

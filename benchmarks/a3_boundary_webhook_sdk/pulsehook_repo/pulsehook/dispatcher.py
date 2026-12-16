import http.client
import re
import ssl
from email.message import Message
from urllib.parse import SplitResult, urljoin, urlsplit

from .headers import HeaderMap
from .models import (
    DeliveryError, DeliveryResponse, OutboundRequest, RedirectHop, RedirectLimitError,
)
from .pool import ConnectionPool, Origin
from .retry import parse_retry_after

_DEFAULT_PORTS = {"http": 80, "https": 443}
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_ENTITY_HEADERS = ("content-length", "content-type", "transfer-encoding", "content-md5")
_METHOD = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_INVALID_URL_CHARACTERS = re.compile(r"[\x00-\x20\x7f\\]")
_DEFAULT_REDIRECT_LIMIT = 5
_MAX_REDIRECT_LIMIT = 15
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024


class HttpDispatcher:
    """Execute one delivery attempt, including its redirects."""

    def __init__(self, pool: ConnectionPool | None = None):
        self._pool = pool if pool is not None else ConnectionPool()

    def close(self) -> None:
        self._pool.close()

    def send(
        self,
        request: OutboundRequest,
        *,
        max_redirects: int | None = None,
        timeout: float | None = None,
    ) -> DeliveryResponse:
        """Send an outbound message and follow its redirect chain."""
        if max_redirects is None:
            max_redirects = _DEFAULT_REDIRECT_LIMIT
        if type(max_redirects) is not int or max_redirects < 0:
            raise ValueError("Redirect limit must be a nonnegative integer")
        limit = min(max_redirects, _MAX_REDIRECT_LIMIT)

        current_url = request.url
        url, origin = self._validate_url(current_url)
        method = request.method
        if not _METHOD.fullmatch(method):
            raise DeliveryError("Invalid HTTP method", current_url)
        headers = self._merge_default_headers(request.headers)
        body = request.body
        self._validate_body(headers, body, current_url)
        history: list[RedirectHop] = []

        while True:
            try:
                status, received_headers, received_body = self._exchange(
                    url, origin, method, headers, body, timeout,
                )
            except (ssl.SSLCertVerificationError, ValueError) as error:
                raise DeliveryError(str(error), current_url, tuple(history)) from error
            except (OSError, http.client.HTTPException) as error:
                raise DeliveryError(
                    str(error), current_url, tuple(history), retryable=True,
                ) from error

            location = received_headers.get("Location")
            if status not in _REDIRECT_STATUSES or location is None:
                return DeliveryResponse(
                    status=status,
                    headers=received_headers,
                    body=received_body,
                    url=current_url,
                    history=tuple(history),
                    text=self._decode_response_body(received_body, received_headers),
                    retry_after=self._extract_retry_hint(received_headers),
                )

            if len(history) >= limit:
                raise RedirectLimitError(
                    "Redirect limit reached", current_url, tuple(history), limit=limit,
                )

            location = location.strip(" \t")
            if _INVALID_URL_CHARACTERS.search(location):
                raise DeliveryError("Invalid redirect location", current_url, tuple(history))
            try:
                next_url = urljoin(current_url, location)
                next_parts, next_origin = self._validate_url(next_url, tuple(history))
            except ValueError as error:
                raise DeliveryError("Invalid redirect location", current_url, tuple(history)) from error

            discard_body = status == 303 or (status in (301, 302) and method == "POST")
            next_method = "GET" if discard_body else method
            headers = self._prepare_redirect_headers(
                headers, discard_body, host_changed=origin != next_origin,
            )
            if discard_body:
                body = None
            history.append(RedirectHop(status, current_url, next_url, method, next_method))
            current_url, method = next_url, next_method
            url, origin = next_parts, next_origin

    @staticmethod
    def _validate_url(
        url: str, history: tuple[RedirectHop, ...] = (),
    ) -> tuple[SplitResult, Origin]:
        """Parse a delivery URL and determine its connection key."""
        try:
            if _INVALID_URL_CHARACTERS.search(url):
                raise ValueError("Invalid character in delivery URL")
            parts = urlsplit(url)
            if parts.scheme not in _DEFAULT_PORTS:
                raise ValueError("Delivery URL must use HTTP or HTTPS")
            if not parts.hostname or parts.username is not None or parts.password is not None:
                raise ValueError("Delivery URL must contain a host without user information")
            if "%" in parts.hostname:
                raise ValueError("Delivery host must be an unescaped name or address")
            host = parts.hostname.encode("idna").decode("ascii").lower()
            port = parts.port
            if port == 0:
                raise ValueError("Delivery URL port must be positive")
        except (ValueError, UnicodeError) as error:
            raise DeliveryError(str(error), url, history) from error
        return parts, (parts.scheme, host, port if port is not None else _DEFAULT_PORTS[parts.scheme])

    @staticmethod
    def _merge_default_headers(headers) -> HeaderMap:
        merged = HeaderMap({"User-Agent": "pulsehook/0.4.2"})
        merged.update(headers)
        return merged

    @staticmethod
    def _validate_body(headers: HeaderMap, body: bytes | None, url: str) -> None:
        if body is not None and not isinstance(body, bytes):
            raise DeliveryError("Body must be bytes", url)
        if "Transfer-Encoding" in headers:
            raise DeliveryError("Transfer-Encoding is managed by the dispatcher", url)
        length = headers.get("Content-Length")
        if length is not None and length != str(len(body) if body is not None else 0):
            raise DeliveryError("Content-Length does not match the body", url)

    def _exchange(
        self,
        url: SplitResult,
        origin: Origin,
        method: str,
        headers: HeaderMap,
        body: bytes | None,
        timeout: float | None,
    ) -> tuple[int, HeaderMap, bytes]:
        target = url.path or "/"
        if url.query:
            target += "?" + url.query
        connection = self._pool.acquire(origin, timeout)
        reusable = False
        try:
            connection.request(method, target, body=body, headers=dict(headers.items()))
            with connection.getresponse() as response:
                raw_headers = response.getheaders()
                self._validate_response_headers(raw_headers)
                received_headers = HeaderMap(raw_headers)
                expected = response.length
                if expected is not None and expected > _MAX_RESPONSE_BYTES:
                    raise ValueError("Response body exceeds the delivery limit")
                received_body = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(received_body) > _MAX_RESPONSE_BYTES:
                    raise ValueError("Response body exceeds the delivery limit")
                if expected is not None and len(received_body) != expected:
                    raise http.client.IncompleteRead(received_body, expected - len(received_body))

                reusable = not response.will_close and response.status not in (101, 204, 304)
                return response.status, received_headers, received_body
        finally:
            self._pool.release(origin, connection, reusable=reusable)

    @staticmethod
    def _validate_response_headers(headers: list[tuple[str, str]]) -> None:
        single_value_fields = {"content-length", "transfer-encoding", "location"}
        seen = set()
        for name, value in headers:
            key = name.lower()
            if key in seen:
                raise ValueError(f"Repeated response header: {name}")
            if key in single_value_fields:
                seen.add(key)
            if key == "content-length" and not re.fullmatch(r"[0-9]+", value.strip(" \t")):
                raise ValueError("Invalid response Content-Length")
            if key == "transfer-encoding" and value.lower().strip(" \t") != "chunked":
                raise ValueError("Unsupported response Transfer-Encoding")
        if {"content-length", "transfer-encoding"} <= seen:
            raise ValueError("Ambiguous response body framing")

    @staticmethod
    def _prepare_redirect_headers(
        current_headers: HeaderMap, method_changed: bool, *, host_changed: bool = False,
    ) -> HeaderMap:
        """Choose the headers to carry into the next hop."""
        headers = current_headers.copy()
        if host_changed:
            headers.pop("host", None)
        if method_changed:
            for name in _ENTITY_HEADERS:
                headers.pop(name, None)
        return headers

    @staticmethod
    def _decode_response_body(body: bytes, headers: HeaderMap) -> str:
        content_type = Message()
        content_type["Content-Type"] = headers.get("Content-Type", "")
        charset = content_type.get_content_charset() or "utf-8"
        try:
            return body.decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            return body.decode("utf-8", errors="replace")

    @staticmethod
    def _extract_retry_hint(headers: HeaderMap) -> float | None:
        return parse_retry_after(headers.get("Retry-After"))

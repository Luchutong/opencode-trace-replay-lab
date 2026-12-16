from collections.abc import Mapping
from dataclasses import dataclass, field

from .headers import HeaderMap


@dataclass(frozen=True)
class EndpointProfile:
    url: str
    default_headers: Mapping[str, str] = field(default_factory=dict)
    authorization: str | None = None
    webhook_token: str | None = None
    cookie: str | None = None
    signing_secret: bytes | None = field(default=None, repr=False)
    timeout: float | None = None
    max_redirects: int | None = None


@dataclass(frozen=True)
class OutboundRequest:
    url: str
    method: str = "GET"
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes | None = None


@dataclass(frozen=True)
class RedirectHop:
    status: int
    url: str
    next_url: str
    method: str
    next_method: str


@dataclass(frozen=True)
class DeliveryResponse:
    status: int
    headers: HeaderMap
    body: bytes
    url: str
    history: tuple[RedirectHop, ...] = ()
    text: str = ""
    retry_after: float | None = None


@dataclass(eq=False)
class DeliveryError(Exception):
    message: str
    url: str | None = None
    history: tuple[RedirectHop, ...] = ()
    retryable: bool = False

    def __str__(self) -> str:
        return self.message


@dataclass(eq=False)
class RedirectLimitError(DeliveryError):
    limit: int = 0

from dataclasses import dataclass, field


@dataclass(frozen=True)
class EndpointConfig:
    url: str
    bearer_token: str | None = None
    signing_secret: bytes | None = None
    timeout_seconds: float = 10.0


@dataclass(frozen=True)
class HttpRequest:
    url: str
    method: str
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes | None = None


@dataclass(frozen=True)
class HttpResponse:
    status: int
    url: str
    headers: dict[str, str]
    body: bytes


class TransportError(Exception):
    def __init__(self, message: str, url: str, retryable: bool = False) -> None:
        super().__init__(message)
        self.url = url
        self.retryable = retryable

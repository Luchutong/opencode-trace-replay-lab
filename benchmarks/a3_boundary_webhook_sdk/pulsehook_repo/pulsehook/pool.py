import http.client
import math
import ssl
import threading

Origin = tuple[str, str, int]


class ConnectionPool:
    """Lease connections exclusively and retain a bounded idle set."""

    def __init__(self, *, max_idle: int = 16, timeout: float = 10.0):
        if type(max_idle) is not int or max_idle < 0:
            raise ValueError("Idle connection limit must be a nonnegative integer")
        self._validate_timeout(timeout)
        self._max_idle = max_idle
        self._timeout = timeout
        self._context = ssl.create_default_context()
        self._idle: list[tuple[Origin, http.client.HTTPConnection]] = []
        self._lock = threading.Lock()
        self._closed = False

    @staticmethod
    def _validate_timeout(timeout: float) -> None:
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("Timeout must be positive and finite")

    def acquire(self, origin: Origin, timeout: float | None = None) -> http.client.HTTPConnection:
        timeout = self._timeout if timeout is None else timeout
        self._validate_timeout(timeout)
        scheme, host, port = origin
        with self._lock:
            if self._closed:
                raise RuntimeError("Connection pool is closed")
            for index in range(len(self._idle) - 1, -1, -1):
                key, connection = self._idle[index]
                if key == origin:
                    self._idle.pop(index)
                    try:
                        connection.timeout = timeout
                        if connection.sock is not None:
                            connection.sock.settimeout(timeout)
                    except (OSError, OverflowError):
                        connection.close()
                        raise
                    return connection
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=self._context)
        if scheme == "http":
            return http.client.HTTPConnection(host, port, timeout=timeout)
        raise ValueError("Unsupported connection scheme")

    def release(
        self, origin: Origin, connection: http.client.HTTPConnection, *, reusable: bool,
    ) -> None:
        evicted = connection
        with self._lock:
            if not self._closed and reusable and connection.sock is not None and self._max_idle:
                self._idle.append((origin, connection))
                evicted = self._idle.pop(0)[1] if len(self._idle) > self._max_idle else None
        if evicted is not None:
            evicted.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            idle, self._idle = self._idle, []
        for _, connection in idle:
            connection.close()

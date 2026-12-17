import hashlib
import hmac
import time


class PayloadSigner:
    """HMAC-SHA256 webhook signature generator and verifier."""

    def __init__(self, secret: bytes, replay_window_seconds: int = 300) -> None:
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("secret must be non-empty bytes")
        self._secret = secret
        self._window = max(1, int(replay_window_seconds))

    def sign(self, body: bytes, timestamp: int | None = None) -> dict[str, str]:
        ts = int(time.time()) if timestamp is None else int(timestamp)
        msg = f"{ts}.".encode("ascii") + (body or b"")
        digest = hmac.new(self._secret, msg, hashlib.sha256).hexdigest()
        return {
            "X-Egress-Timestamp": str(ts),
            "X-Egress-Signature": digest,
        }

    def verify(self, body: bytes, timestamp_header: str, sig_header: str, now: int | None = None) -> bool:
        try:
            ts = int(timestamp_header)
        except (TypeError, ValueError):
            return False
        current = int(time.time()) if now is None else int(now)
        if abs(current - ts) > self._window:
            return False
        expected = self.sign(body, timestamp=ts)["X-Egress-Signature"]
        return hmac.compare_digest(expected, str(sig_header or ""))

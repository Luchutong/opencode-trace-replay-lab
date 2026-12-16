import hmac
import re
import time
from collections.abc import Mapping

from .headers import HeaderMap

_TIMESTAMP = re.compile(r"[0-9]{1,20}")
_SIGNATURE = re.compile(r"sha256=[0-9a-f]{64}")


class WebhookSigner:
    def __init__(self, secret: bytes, *, replay_window: int = 300):
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("Signing secret must be nonempty bytes")
        if type(replay_window) is not int or replay_window < 0:
            raise ValueError("Replay window must be a nonnegative integer")
        self._secret = secret
        self._replay_window = replay_window

    def _digest(self, body: bytes, stamp: str) -> str:
        payload = stamp.encode("ascii") + b"." + body
        return "sha256=" + hmac.digest(self._secret, payload, "sha256").hex()

    def sign(self, body: bytes, *, timestamp: int | None = None) -> HeaderMap:
        stamp = str(int(time.time()) if timestamp is None else timestamp)
        if not _TIMESTAMP.fullmatch(stamp):
            raise ValueError("Invalid signing timestamp")
        return HeaderMap({
            "X-Pulse-Timestamp": stamp,
            "X-Pulse-Signature": self._digest(body, stamp),
        })

    def verify(
        self, body: bytes, headers: Mapping[str, str], *, now: int | None = None,
    ) -> bool:
        try:
            fields = HeaderMap(headers)
        except ValueError:
            return False
        stamp = fields.get("X-Pulse-Timestamp", "")
        signature = fields.get("X-Pulse-Signature", "")
        if not _TIMESTAMP.fullmatch(stamp) or not _SIGNATURE.fullmatch(signature):
            return False
        current = int(time.time()) if now is None else now
        if abs(current - int(stamp)) > self._replay_window:
            return False
        return hmac.compare_digest(self._digest(body, stamp), signature)

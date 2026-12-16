import math
import random
import re
import time
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime

_DELTA_SECONDS = re.compile(r"[0-9]+")


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Return the delay in seconds from an HTTP date or delta."""
    if value is None:
        return None
    value = value.strip(" \t")
    if _DELTA_SECONDS.fullmatch(value):
        return float(value)
    try:
        deadline = parsedate_to_datetime(value)
        if deadline.tzinfo is None:
            deadline = deadline.replace(tzinfo=timezone.utc)
        reference = time.time() if now is None else now
        return max(0.0, deadline.timestamp() - reference)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    base_delay: float = 0.25
    max_delay: float = 30.0
    retry_statuses: frozenset[int] = frozenset({408, 429, 500, 502, 503, 504})

    def __post_init__(self) -> None:
        if type(self.max_attempts) is not int or self.max_attempts < 1:
            raise ValueError("Attempt count must be a positive integer")
        if not (math.isfinite(self.base_delay) and math.isfinite(self.max_delay)):
            raise ValueError("Retry delays must be finite")
        if not 0 <= self.base_delay <= self.max_delay:
            raise ValueError("Retry delays must be nonnegative and ordered")

    def delay(self, attempt: int, *, retry_after: float | None = None) -> float | None:
        if attempt < 1:
            raise ValueError("Attempt numbers start at one")
        if attempt >= self.max_attempts:
            return None
        if retry_after is not None and retry_after > self.max_delay:
            return None
        try:
            ceiling = min(self.max_delay, math.ldexp(self.base_delay, attempt - 1))
        except OverflowError:
            ceiling = self.max_delay if self.base_delay else 0.0
        delay = random.uniform(0.0, ceiling)
        return max(delay, retry_after) if retry_after is not None else delay

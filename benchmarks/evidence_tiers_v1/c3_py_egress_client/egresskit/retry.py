from dataclasses import dataclass


@dataclass(frozen=True)
class BackoffPolicy:
    max_attempts: int = 3
    base_delay_seconds: float = 0.25
    max_delay_seconds: float = 10.0
    retry_statuses: frozenset[int] = frozenset({429, 502, 503, 504})

    def compute_delay(self, attempt: int, retry_after: str | None = None) -> float | None:
        if attempt >= self.max_attempts:
            return None
        if retry_after:
            token = retry_after.strip()
            if token.isascii() and token.isdigit():
                return min(float(int(token)), self.max_delay_seconds)
        raw = self.base_delay_seconds * (2 ** max(0, attempt - 1))
        return min(raw, self.max_delay_seconds)

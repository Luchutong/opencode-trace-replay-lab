import threading
from collections import defaultdict


class QueryMetrics:
    """In-memory counters for ledger store operations."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: dict[str, int] = defaultdict(int)
        self._total_ms: dict[str, float] = defaultdict(float)

    def record(self, op_name: str, elapsed_ms: float) -> None:
        with self._lock:
            self._counts[op_name] += 1
            self._total_ms[op_name] += max(0.0, float(elapsed_ms))

    def snapshot(self) -> dict[str, dict[str, float]]:
        with self._lock:
            return {
                name: {
                    "count": self._counts[name],
                    "avg_ms": round(self._total_ms[name] / self._counts[name], 3),
                }
                for name in sorted(self._counts)
            }

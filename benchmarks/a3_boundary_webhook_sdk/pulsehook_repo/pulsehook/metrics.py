import math
import threading
from collections import Counter, deque
from dataclasses import dataclass, field


@dataclass
class _HostMetrics:
    count: int = 0
    errors: int = 0
    statuses: Counter[int] = field(default_factory=Counter)
    redirect_hops: int = 0
    latencies: deque[float] = field(default_factory=lambda: deque(maxlen=1024))


class DeliveryMetrics:
    """Track attempt totals and a recent latency sample per host."""

    def __init__(self):
        self._hosts: dict[str, _HostMetrics] = {}
        self._lock = threading.Lock()

    def record(
        self, host: str, *, status: int | None, redirect_hops: int, latency: float,
    ) -> None:
        with self._lock:
            metrics = self._hosts.get(host)
            if metrics is None:
                metrics = self._hosts[host] = _HostMetrics()
            metrics.count += 1
            metrics.redirect_hops += redirect_hops
            metrics.latencies.append(latency)
            if status is None:
                metrics.errors += 1
            else:
                metrics.statuses[status] += 1

    def snapshot(self) -> dict[str, dict]:
        """Return cumulative counts and latency percentiles in seconds."""
        with self._lock:
            result = {}
            for host, metrics in self._hosts.items():
                latencies = sorted(metrics.latencies)
                percentiles = {
                    f"p{percentile}": latencies[math.ceil(len(latencies) * percentile / 100) - 1]
                    for percentile in (50, 95, 99)
                }
                result[host] = {
                    "count": metrics.count,
                    "errors": metrics.errors,
                    "statuses": dict(metrics.statuses),
                    "redirect_hops": metrics.redirect_hops,
                    "latency_seconds": percentiles,
                }
            return result

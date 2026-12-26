import time
from collections import defaultdict, deque


class SecurityGuard:
    def __init__(self, max_age_seconds: int = 300, max_failures: int = 10, window_seconds: int = 60):
        self.max_age_seconds = max_age_seconds
        self.max_failures = max_failures
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def verify_timestamp(self, event_timestamp: int | float) -> bool:
        now = time.time()
        return abs(now - event_timestamp) <= self.max_age_seconds

    def is_rate_limited(self, client_key: str) -> bool:
        now = time.time()
        q = self._failures[client_key]
        while q and (now - q[0]) > self.window_seconds:
            q.popleft()
        return len(q) >= self.max_failures

    def record_failure(self, client_key: str) -> None:
        self._failures[client_key].append(time.time())
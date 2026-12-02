from collections import deque


class PortScanDetector:
    def __init__(self, window_seconds: int = 10, threshold: int = 5):
        self.window_seconds = window_seconds
        self.threshold = threshold
        self._recent_ports = {}

    def observe(
        self, timestamp: int, source: str, destination: str, port: int
    ) -> tuple[int, bool]:
        ports = self._recent_ports.setdefault((source, destination), {})

        cutoff = timestamp - self.window_seconds
        for old_port in [p for p, seen in ports.items() if seen < cutoff]:
            del ports[old_port]

        count_before = len(ports)
        ports[port] = timestamp
        count_after = len(ports)

        should_alert = count_before < self.threshold <= count_after
        return count_after, should_alert

    def recent_ports(self, source: str, destination: str) -> dict[int, int]:
        """Return a copy of the port timestamps after the pair's last event."""
        return self._recent_ports.get((source, destination), {}).copy()


class FailedLoginDetector:
    def __init__(self, window_seconds: int = 10, threshold: int = 5):
        self.window_seconds = window_seconds
        self.threshold = threshold
        self._failures: dict[tuple[str, str], deque[int]] = {}

    def observe(
        self, timestamp: int, source: str, destination: str, failed: bool
    ) -> tuple[int, bool]:
        failures = self._failures.setdefault((source, destination), deque())
        cutoff = timestamp - self.window_seconds
        while failures and failures[0] < cutoff:
            failures.popleft()

        count_before = len(failures)
        if failed:
            failures.append(timestamp)

        count_after = len(failures)
        return count_after, count_before < self.threshold <= count_after

    def recent_failures(self, source: str, destination: str) -> tuple[int, ...]:
        """Return the failed sign-in timestamps after the pair's last event."""
        return tuple(self._failures.get((source, destination), ()))

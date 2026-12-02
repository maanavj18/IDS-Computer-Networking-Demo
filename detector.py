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
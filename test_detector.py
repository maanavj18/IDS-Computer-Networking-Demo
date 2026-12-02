import unittest

from detector import PortScanDetector

SRC = "client-a"
DST = "file-server"

NORMAL = [(0, 443), (2, 443), (4, 443), (6, 443), (8, 443)]
SCAN = [(0, 443), (2, 22), (4, 80), (6, 445), (8, 3389)]


def run(detector, events, source=SRC, destination=DST):
    return [detector.observe(t, source, destination, p) for t, p in events]


class PortScanDetectorTests(unittest.TestCase):
    def test_normal_trace(self):
        results = run(PortScanDetector(), NORMAL)
        self.assertEqual([count for count, _ in results], [1, 1, 1, 1, 1])
        self.assertEqual([flag for _, flag in results], [False] * 5)

    def test_simulated_scan(self):
        detector = PortScanDetector()
        results = run(detector, SCAN)
        self.assertEqual([count for count, _ in results], [1, 2, 3, 4, 5])
        self.assertEqual(
            [flag for _, flag in results], [False, False, False, False, True]
        )
        self.assertEqual(detector.observe(9, SRC, DST, 8080), (6, False))

    def test_window_boundary(self):
        ports = [443, 22, 80, 445, 3389]

        detector = PortScanDetector()
        results = run(detector, list(zip([0, 2, 4, 6, 10], ports)))
        self.assertEqual(results[-1], (5, True))

        detector = PortScanDetector()
        results = run(detector, list(zip([0, 2, 4, 6, 11], ports)))
        self.assertEqual(results[-1], (4, False))

    def test_repeated_port_refresh(self):
        detector = PortScanDetector()
        detector.observe(0, SRC, DST, 443)
        detector.observe(7, SRC, DST, 443)
        self.assertEqual(detector.observe(11, SRC, DST, 22), (2, False))

    def test_independent_pairs(self):
        detector = PortScanDetector()
        run(detector, [(0, 443), (1, 22), (2, 80), (3, 445)])
        self.assertEqual(detector.observe(4, "client-b", DST, 3389), (1, False))
        self.assertEqual(detector.observe(5, SRC, "other-server", 3389), (1, False))
        self.assertEqual(detector.observe(6, SRC, DST, 3389), (5, True))

    def test_second_burst_after_expiry(self):
        detector = PortScanDetector()
        second_burst = [(t + 30, p) for t, p in SCAN]
        results = run(detector, SCAN + second_burst)
        timestamps = [t for t, _ in SCAN + second_burst]
        alert_times = [t for t, (_, flag) in zip(timestamps, results) if flag]
        self.assertEqual(alert_times, [8, 38])


if __name__ == "__main__":
    unittest.main()
import unittest

from detector import FailedLoginDetector
from replay import Replay, SCENARIOS


class ReplayTests(unittest.TestCase):
    def test_step_and_clock_replay_produce_the_same_evidence_and_alerts(self):
        expected = (
            ([1, 1, 1, 1, 1], []),
            ([1, 2, 3, 4, 5], [8]),
            ([1, 2, 3, 4, 1], []),
            ([1, 2, 2, 3, 4, 5], [10]),
        )
        for scenario, (counts, alert_times) in zip(SCENARIOS, expected):
            with self.subTest(scenario=scenario.name):
                stepping = Replay(scenario)
                while stepping.next_event is not None:
                    stepping.step()

                playing = Replay(scenario)
                while playing.next_event is not None:
                    playing.tick()

                self.assertEqual(playing.observations, stepping.observations)
                self.assertEqual([len(row.evidence) for row in playing.observations], counts)
                self.assertEqual(
                    [row.event.timestamp for row in playing.observations if row.alert],
                    alert_times,
                )

    def test_clock_expires_ports_between_events(self):
        replay = Replay(SCENARIOS[2])
        while replay.timestamp < 10:
            replay.tick()
        self.assertEqual([item.timestamp for item in replay.active_window()], [0, 2, 4, 6])

        self.assertEqual(replay.tick(), [])
        self.assertEqual(replay.timestamp, 11)
        self.assertEqual([item.timestamp for item in replay.active_window()], [2, 4, 6])

    def test_reset_clears_detector_and_preserves_recorded_alert_evidence(self):
        replay = Replay(SCENARIOS[3])
        while replay.next_event is not None:
            replay.step()
        alert = replay.observations[-1]
        self.assertTrue(alert.alert)
        self.assertEqual([item.timestamp for item in alert.evidence], [0, 2, 6, 8, 10])

        replay.reset()
        self.assertEqual(replay.timestamp, -1)
        self.assertEqual(replay.observations, [])
        self.assertEqual(replay.active_window(), ())
        self.assertEqual(len(replay.step().evidence), 1)
        self.assertEqual(len(alert.evidence), 5)

    def test_failed_sign_in_alerts_once_per_threshold_crossing_and_pair(self):
        detector = FailedLoginDetector()
        for timestamp in range(4):
            self.assertEqual(
                detector.observe(timestamp, "client-a", "auth-server", True),
                (timestamp + 1, False),
            )

        self.assertEqual(detector.observe(4, "client-b", "auth-server", True), (1, False))
        self.assertEqual(detector.observe(5, "client-a", "auth-server", False), (4, False))
        self.assertEqual(detector.observe(6, "client-a", "auth-server", True), (5, True))
        self.assertEqual(detector.observe(7, "client-a", "auth-server", True), (6, False))

        for timestamp in range(20, 24):
            self.assertEqual(
                detector.observe(timestamp, "client-a", "auth-server", True),
                (timestamp - 19, False),
            )
        self.assertEqual(detector.observe(24, "client-a", "auth-server", True), (5, True))

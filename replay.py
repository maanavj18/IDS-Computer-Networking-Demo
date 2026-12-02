import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from detector import FailedLoginDetector, PortScanDetector


DATA_DIR = Path(__file__).resolve().parent / "data"


@dataclass(frozen=True)
class Scenario:
    name: str
    filename: str
    field: str
    rule: str
    measure: str

    def describe(self, value: str) -> str:
        if self.field == "port":
            return f"Port {value}"
        return f"Sign-in {value}"


SCENARIOS = (
    Scenario("Normal traffic", "normal.csv", "port", "Port scan", "distinct ports"),
    Scenario("Simulated scan", "simulated_scan.csv", "port", "Port scan", "distinct ports"),
    Scenario("Slow scan", "slow_scan.csv", "port", "Port scan", "distinct ports"),
    Scenario(
        "Failed sign-ins", "failed_sign_ins.csv", "outcome",
        "Repeated failed sign-ins", "failed sign-ins",
    ),
)


@dataclass(frozen=True)
class Event:
    timestamp: int
    source: str
    destination: str
    value: str


@dataclass(frozen=True)
class WindowEntry:
    timestamp: int
    detail: str


@dataclass(frozen=True)
class Observation:
    event: Event
    evidence: tuple[WindowEntry, ...]
    alert: bool


class Replay:
    def __init__(self, scenario: Scenario):
        self.scenario = scenario
        with (DATA_DIR / scenario.filename).open(encoding="utf-8", newline="") as trace:
            self.events = tuple(
                Event(int(row["timestamp"]), row["source"], row["destination"], row[scenario.field])
                for row in csv.DictReader(trace)
            )
        self.reset()

    def reset(self) -> None:
        if self.scenario.field == "port":
            self.detector = PortScanDetector()
        else:
            self.detector = FailedLoginDetector()
        self.timestamp = -1
        self.observations: list[Observation] = []

    @property
    def next_event(self) -> Optional[Event]:
        index = len(self.observations)
        return self.events[index] if index < len(self.events) else None

    def step(self) -> Optional[Observation]:
        event = self.next_event
        if event is None:
            return None
        return self._observe(event)

    def _observe(self, event: Event) -> Observation:
        self.timestamp = event.timestamp
        if isinstance(self.detector, PortScanDetector):
            _, alert = self.detector.observe(
                event.timestamp, event.source, event.destination, int(event.value)
            )
        else:
            _, alert = self.detector.observe(
                event.timestamp, event.source, event.destination, event.value == "failed"
            )

        observation = Observation(event, self._evidence(event), alert)
        self.observations.append(observation)
        return observation

    def tick(self) -> list[Observation]:
        """Advance the replay clock one second and process any due events."""
        if self.next_event is None:
            return []

        target = self.timestamp + 1
        due = []
        while (event := self.next_event) is not None and event.timestamp <= target:
            due.append(self._observe(event))
        self.timestamp = target
        return due

    def active_window(self) -> tuple[WindowEntry, ...]:
        if self.observations:
            return self._evidence(self.observations[-1].event)
        return ()

    def _evidence(self, event: Event) -> tuple[WindowEntry, ...]:
        cutoff = self.timestamp - self.detector.window_seconds
        if isinstance(self.detector, PortScanDetector):
            ports = self.detector.recent_ports(event.source, event.destination)
            return tuple(
                WindowEntry(seen, self.scenario.describe(str(port)))
                for port, seen in sorted(ports.items(), key=lambda entry: entry[1])
                if seen >= cutoff
            )

        return tuple(
            WindowEntry(seen, self.scenario.describe("failed"))
            for seen in self.detector.recent_failures(event.source, event.destination)
            if seen >= cutoff
        )

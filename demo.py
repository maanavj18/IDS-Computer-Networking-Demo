import csv
from pathlib import Path

from detector import PortScanDetector


def replay(title: str, path: Path) -> None:
    detector = PortScanDetector()
    total_alerts = 0
    print(title)

    with path.open(encoding="utf-8", newline="") as trace:
        for row in csv.DictReader(trace):
            timestamp = int(row["timestamp"])
            source = row["source"]
            destination = row["destination"]
            port = int(row["port"])
            distinct, should_alert = detector.observe(timestamp, source, destination, port)

            print(
                f"t={timestamp:02d}s  {source} -> {destination}  "
                f"port={port:<4}  distinct={distinct}"
            )
            if should_alert:
                print(
                    f"ALERT at t={timestamp:02d}s: {source} -> {destination} contacted "
                    f"{distinct} distinct ports within {detector.window_seconds} seconds."
                )
                total_alerts += 1

    print(f"Total alerts: {total_alerts}")


if __name__ == "__main__":
    data_dir = Path(__file__).resolve().parent / "data"
    replay("NORMAL TRAFFIC", data_dir / "normal.csv")
    print()
    replay("SIMULATED PORT SCAN", data_dir / "simulated_scan.csv")

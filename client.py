import argparse
import csv
import socket
import time
from pathlib import Path

from demo_config import HOST, PORT_MAP


TRACES = {
    "normal": "normal.csv",
    "scan": "simulated_scan.csv",
}


def replay(trace_path: Path) -> None:
    total_connections = 0
    with trace_path.open(encoding="utf-8", newline="") as trace:
        rows = csv.DictReader(trace)
        started_at = time.monotonic()
        for row in rows:
            timestamp = int(row["timestamp"])
            port = PORT_MAP[int(row["port"])]
            remaining = started_at + timestamp - time.monotonic()
            if remaining > 0:
                time.sleep(remaining)

            try:
                with socket.create_connection((HOST, port), timeout=2):
                    pass
            except OSError as error:
                raise SystemExit(f"Could not connect to {HOST}:{port}: {error}") from error

            total_connections += 1
            print(f"Connected to {HOST}:{port}", flush=True)

    print(f"Total connections: {total_connections}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Replay a local IDS traffic trace.")
    parser.add_argument("trace", choices=TRACES)
    args = parser.parse_args()
    data_dir = Path(__file__).resolve().parent / "data"
    replay(data_dir / TRACES[args.trace])

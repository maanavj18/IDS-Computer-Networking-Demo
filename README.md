# Network IDS demo

A small Python demo that replays fictional network events from two local CSV files. Both traces contain five connections from `client-a` to `file-server` at the same times. The destination ports are the only difference.

## Traffic traces

| Trace | Destination ports in order | Expected result |
| --- | --- | --- |
| [Normal traffic](data/normal.csv) | 443, 443, 443, 443, 443 | 0 alerts |
| [Simulated scan](data/simulated_scan.csv) | 443, 22, 80, 445, 3389 | 1 alert at 8 seconds |

The detector counts distinct destination ports for each source and destination pair within a rolling 10-second window. An alert fires when the count reaches five. Each CSV row contains a timestamp in seconds from the start of the replay, the source, the destination, and the destination port.

## Running the demo

Use Python 3.9 or newer. The demo uses the standard library, runs offline, and replays the recorded timestamps without waiting.

Once the detector and replay are on the branch, run these commands from the repository root:

```sh
python3 -B -m unittest -v
python3 -B demo.py
```

## Team handoff

Aryahi prepares and verifies the traces. Chanel implements and tests the detector. Maanav connects the detector to the terminal replay and verifies both alert totals.

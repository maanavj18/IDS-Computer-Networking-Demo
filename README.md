# Network IDS demo

A Python demo that replays fictional events from local CSV files. The dashboard shows the event log, the current rule window, and the evidence behind each alert.

## Traffic traces

| Trace | Recorded events | Expected result |
| --- | --- | --- |
| [Normal traffic](data/normal.csv) | 443, 443, 443, 443, 443 | 0 alerts |
| [Simulated scan](data/simulated_scan.csv) | 443, 22, 80, 445, 3389 | 1 alert at 8 seconds |
| [Slow scan](data/slow_scan.csv) | 443, 22, 80, 445, 3389 | 0 alerts |
| [Failed sign-ins](data/failed_sign_ins.csv) | 5 failures and 1 success | 1 alert at 10 seconds |

For each source and destination pair, the port-scan rule counts distinct destination ports and the sign-in rule counts failures. Both use a rolling 10-second window and alert when the count reaches five. A successful sign-in appears in the event log and leaves the failure count unchanged.

## Running the demo

Use Python 3.9 or newer with Tkinter for the dashboard. Both versions replay local files offline.

Launch the dashboard from the repository root.

```sh
python -B dashboard.py
```

Choose a scenario. **Play** follows the recorded timestamps, **Pause** freezes the clock, **Step** jumps to the next event, and **Reset** clears the replay. Select an alert to see the evidence captured when the rule fired.

For a live walkthrough, step through the simulated scan to 6 seconds and pause on `4 / 5 distinct ports`. Step once more and open the alert at 8 seconds. Then play the slow scan and watch ports leave the window before the fifth connection. Finish with the failed sign-in trace to show how a second rule handles a different event type.

Run the original two-trace terminal demo and the tests with these commands.

```sh
python -B demo.py
python -B -m unittest -v
```

## Team handoff

Aryahi prepares and verifies the traces. Chanel implements and tests the detector. Maanav connects the detector to the terminal replay and verifies both alert totals.

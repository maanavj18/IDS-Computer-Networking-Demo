# Network IDS demo

A small Python intrusion detection demo. A local server listens on five TCP ports and feeds every accepted connection into a port-scan detector. A client replays two traffic traces as real TCP connections. Both traces make five connections at the same times, about 0, 2, 4, 6, and 8 seconds. Only the destination ports differ.

## Detection rule

For each source and destination pair, the detector counts how many distinct destination ports were contacted within a rolling 10-second window. It raises one alert when that count reaches five. The rule is in `detector.py`, and `test_detector.py` covers six scenarios.

In the live demo, the server passes each accepted connection's actual local destination port to the detector, so the IDS only sees connections accepted by this server. The client's temporary source port is not part of the rule.

## Traffic traces

| Trace | CSV ports in order | Live TCP ports | Expected result |
| --- | --- | --- | --- |
| [Normal traffic](data/normal.csv) | 443, 443, 443, 443, 443 | 18443 (five times) | 0 alerts |
| [Simulated scan](data/simulated_scan.csv) | 443, 22, 80, 445, 3389 | 18443, 18444, 18445, 18446, 18447 | 1 alert on the fifth connection |

`demo_config.py` maps each CSV port to a local demo port on `127.0.0.1`.

## Requirements

Python 3.9 or newer with the standard library only. Everything runs locally on `127.0.0.1`. Run all commands from the repository root. On Windows, use `py -3` in place of `python` if `python` is not available.

## Running the live demo

1. Check that the detector tests pass:

   ```sh
   python -B -m unittest -v
   ```

2. In terminal 1, start the server:

   ```sh
   python -B server.py
   ```

   Wait for the ready line:

   ```text
   Listening on 127.0.0.1 (TCP ports 18443, 18444, 18445, 18446, 18447)
   ```

3. In terminal 2, replay the normal trace. It takes about 8 seconds:

   ```sh
   python -B client.py normal
   ```

4. Wait at least 12 seconds so the normal connections age out of the 10-second window.

5. In terminal 2, replay the simulated scan. It also takes about 8 seconds:

   ```sh
   python -B client.py scan
   ```

6. Stop the server with Ctrl+C in terminal 1. It prints `Server stopped.`

Restart the server before each full run so the detector starts with no history.

## Expected output

Each client run prints five connections and a total:

```text
Connected to 127.0.0.1:18443
Connected to 127.0.0.1:18443
Connected to 127.0.0.1:18443
Connected to 127.0.0.1:18443
Connected to 127.0.0.1:18443
Total connections: 5
```

The scan run prints ports 18443 through 18447 in order instead.

The server prints one line per connection. The `t=` values are whole seconds since the server started, so they depend on when you run each client. The ports, distinct counts, and alert placement should match this verified run:

```text
Listening on 127.0.0.1 (TCP ports 18443, 18444, 18445, 18446, 18447)
t=01s  127.0.0.1 -> 127.0.0.1  port=18443  distinct=1
t=03s  127.0.0.1 -> 127.0.0.1  port=18443  distinct=1
t=05s  127.0.0.1 -> 127.0.0.1  port=18443  distinct=1
t=07s  127.0.0.1 -> 127.0.0.1  port=18443  distinct=1
t=09s  127.0.0.1 -> 127.0.0.1  port=18443  distinct=1
t=21s  127.0.0.1 -> 127.0.0.1  port=18443  distinct=1
t=23s  127.0.0.1 -> 127.0.0.1  port=18444  distinct=2
t=25s  127.0.0.1 -> 127.0.0.1  port=18445  distinct=3
t=27s  127.0.0.1 -> 127.0.0.1  port=18446  distinct=4
t=29s  127.0.0.1 -> 127.0.0.1  port=18447  distinct=5
ALERT at t=29s: 127.0.0.1 -> 127.0.0.1 contacted 5 distinct ports within 10 seconds.

Server stopped.
```

| Run | Server destination ports | Distinct counts | Alerts |
| --- | --- | --- | --- |
| Normal | 18443, 18443, 18443, 18443, 18443 | 1, 1, 1, 1, 1 | 0 |
| Simulated scan | 18443, 18444, 18445, 18446, 18447 | 1, 2, 3, 4, 5 | 1, immediately after port 18447 |

## Backup: CSV-only replay

If the live demo cannot run, this command replays both traces through the same detector in one terminal, without network connections or waiting:

```sh
python -B demo.py
```

It prints 0 alerts for the normal trace and 1 alert at t=08s for the simulated scan.

## Troubleshooting

- **`Could not listen on 127.0.0.1:<port>`:** another program, or a server you left running, is using that port. Stop it and start the server again.
- **`Could not connect to 127.0.0.1:<port>`:** the server is not running. Start it in terminal 1 first.
- **No alert on the scan:** restart the server and wait at least 12 seconds between the two client runs.
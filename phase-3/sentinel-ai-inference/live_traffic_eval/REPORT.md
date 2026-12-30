# Near-live capture (live_traffic.py): first supervised tests

30 December 2026, this PC, Wi-Fi adapter. Everything was a dry run: real traffic was scored, **nothing was written to the database**.
The decision stays with our `v11m_combo`; v4 is the second opinion. The tool only listens. It is not scheduled and not running.

## Two live runs of five minutes

| | Run 1 (13:15 UTC) | Run 2 (13:36 UTC, after the UDP fix) |
|---|---|---|
| Packets | 15,643 | 27,656 |
| One-minute slices captured / dropped | 5 / 0 | 5 / 0 |
| Packets dropped by Npcap | 0 | 0 |
| Connections scored | 389 | 414 |
| Decided by v11m_combo | 389 | 414 |
| Alerts, all "low" | 10 (2.6%) | 7 (1.7%) |
| Reasons (one alert can have two) | beacon v2 9, v11m 2 | beacon v2 6, v11m 1 |
| v4 would have alerted | 181 (47%) | 255 (62%) |
| Counting-rule alerts | 0 | 0 |
| Result ready after the slice began | 51 to 81 s | 69 to 83 s |

No attack was run, so we count every alert as false. Nobody checked each connection. A Docker image was being built during run 2.

Memory: the capture program at most 101 MB, the AI service at most 437 MB (working set). Free memory of the PC (16 GB) fell to
**343 MB** in run 2. Docker, the database and other programs use most of it.

**Fixed after run 1:** for a UDP connection that was already running, the first packet seen can be the answer. The tool then took the
server for the client. If the other side uses a port below 1024, the side with the higher port is now the client.

## Does cutting traffic into minutes change the result?

`replay_saved.py` on the home recording of 23 December 2026 (25 minutes, normal use):

| | One-minute slices, as live | Whole recording at once |
|---|---|---|
| Connections | 1,782 | 1,767 |
| Alerts, all "low" | 49 (2.75%) | 42 (2.38%) |
| v4 would have alerted | 67.8% | 71.3% |

So the live path gives slightly more false alerts, not many times more. This recording was used in earlier work on the models, so
2.75% is not an independent result.

## What this does not show

- **No attack was sent through this path.** Detection was measured elsewhere, on saved recordings.
- Ten minutes of one PC's Wi-Fi traffic is a short test. Long running was not tested.
- About 1 in 40 to 1 in 60 normal connections still raises a low alert, often a regular DNS or HTTPS connection.
- Other devices on the Wi-Fi are not visible, except their traffic with this PC.
- CICFlowMeter starts a new connection for packets after the end of one, so some connections appear from server to client.

## Run it

    python run_services.py                         (keeps the AI service and the receiver running, Ctrl+C stops it)
    python live_traffic.py --minutes 5 --dry-run

Without `--dry-run` the results go to `sentinel-ml-alerts` and can change the security score.

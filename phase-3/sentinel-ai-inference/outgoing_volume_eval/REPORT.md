# Large uploads: test on saved recordings (30 December 2026)

Rule: one computer sends 100 MB to one internet address, or 500 MB to all of them, within an hour (`outgoing_volume.py`).

| Recording | Hours | Packets | Most MB to one address in an hour | Most MB to all in an hour | Alerts |
|---|---|---|---|---|---|
| home | 0.42 | 190,497 | 10.9 | 20.5 | 0 |
| monday | 8.09 | 11,709,971 | 3.2 | 7.9 | 0 |
| tuesday | 8.12 | 11,551,954 | 4.4 | 12.2 | 0 |
| wednesday | 8.46 | 13,788,878 | 4.7 | 10.4 | 0 |
| thursday | 8.1 | 9,322,025 | 15.1 | 15.4 | 0 |
| friday | 8.05 | 9,997,874 | 1.5 | 5.7 | 0 |
| lab | 2.37 | 3,464,433 | 164.6 | 236.3 | 1 |

- **1 alert in 43.6 hours, and it is a false one**: 164 MB in the lab recording went to Microsoft SharePoint/OneDrive while no attack ran. The limit was not changed to hide it.
- **No recording holds a known data theft of this size**, so these recordings give no detection rate. The rule itself is covered by unit tests only.
- Every recording is shorter than 24 hours, so the comparison with a computer's usual amount was never used here.
- Byte counts were checked against Wireshark on the home recording: 493 of 493 address pairs identical, 153,172,417 bytes.
- Live capture test: 2.5 minutes, 23,018 packets, no slice dropped; the alert path was run with a very low limit.
- Test stage: alerts go to a local file only, not to the database, the dashboard or the security score. IPv6 is not counted.

Repeat: `python replay.py NAME CAPTURE`, then `python replay.py summary`.

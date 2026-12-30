# CICFlowMeter images

Both images run the official Java CICFlowMeter, commit `98a5eba`, offline (`--network none`).

| | `Dockerfile` (full) | `Dockerfile.slim` |
|---|---|---|
| Tag | `sentinel-cicflowmeter:98a5eba` | `sentinel-cicflowmeter:98a5eba-slim` |
| Disk use | 1.16 GB | 447 MB |
| Known critical vulnerabilities | 29 | 1 (CVE-2025-66516, tika-core) |
| Known high vulnerabilities | 69 | 7 |
| Used by | earlier research scripts | `live_traffic.py`, `score_pcap_java.py` |

Vulnerabilities: Trivy 0.77.0, database of 26 December 2026, scanned 30 December 2026. These are known CVEs in installed packages.
Whether they can be exploited here was not tested.

The slim image leaves out the source tree, the build tools and eight libraries that the command line program does not load.
log4j 1.2.17 is replaced by reload4j 1.2.27.

## Same output

Five saved recordings went through both images on 30 December 2026. Every CSV was byte-identical.

| Recording | Flows | CSV bytes | SHA-256 (first 16) |
|---|---|---|---|
| ssh_sorted.pcap | 4,144 | 2,266,516 | d99769861ebba8a6 |
| run8.pcap (Modbus) | 7,160 | 4,082,629 | 0ee8bb8c4942b362 |
| bot_s06_donbot.pcap | 4,810 | 2,030,254 | 5b8cef08944b8a6f |
| live_eth.pcap (home) | 1,767 | 1,088,543 | 0801709b52d76bca |
| smb_sorted.pcap | 10,088 | 6,269,087 | 402a028ba3fc90ef |

This covers these five recordings. A file type that they do not contain was not compared.

## Build

```powershell
docker build -f Dockerfile.slim -t sentinel-cicflowmeter:98a5eba-slim .
```

To go back, set the tag to `sentinel-cicflowmeter:98a5eba` in the two scripts. The full image is still on this PC.

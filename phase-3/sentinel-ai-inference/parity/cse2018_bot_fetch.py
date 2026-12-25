"""Fetch the CSE-CIC-IDS2018 Friday-02-03-2018 (Botnet day) host pcaps used as an INDEPENDENT Botnet test set.

10 hosts that the dataset documentation lists as Bot victims plus 4 hosts of the same Windows server image that are
not listed (benign comparison). Each member is fetched by HTTP Range from the public AWS bucket and CRC-checked
(fetch_zip_member.py). Final check only: nothing is tuned on this data.
Usage (Phase 2 venv): python -I cse2018_bot_fetch.py OUT_DIR
"""
import os
import subprocess
import sys
import time
from pathlib import Path

URL = ("https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/Original%20Network%20Traffic%20and%20Log%20data/"
       "Friday-02-03-2018/pcap.zip")
VICTIMS = ["172.31.69.23", "172.31.69.17", "172.31.69.14", "172.31.69.12", "172.31.69.10", "172.31.69.8",
           "172.31.69.6", "172.31.69.26", "172.31.69.29", "172.31.69.30"]
OTHERS = ["172.31.69.13", "172.31.69.9", "172.31.66.25", "172.31.68.19"]
HERE = Path(__file__).resolve().parent
out = Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
LOG = open(out / "fetch_members.log", "a", encoding="utf-8")
sys.stdout = open(out / "fetch.log", "a", encoding="utf-8")
os.environ.setdefault("FETCH_CHUNK_MB", "1")
os.environ.setdefault("FETCH_TIMEOUT_S", "300")
# smallest first, alternating victim / other, so a usable test set exists early on a slow link
ORDER = ["172.31.69.26", "172.31.68.19", "172.31.69.12", "172.31.69.9", "172.31.69.29", "172.31.66.25",
         "172.31.69.30", "172.31.69.13", "172.31.69.17", "172.31.69.14", "172.31.69.10", "172.31.69.23",
         "172.31.69.6", "172.31.69.8"]
assert sorted(ORDER) == sorted(VICTIMS + OTHERS)
for ip in ORDER:
    dst = out / f"{ip}.pcap"
    if (out / f"{ip}.pcap.json").exists():
        print("have", ip, flush=True)
        continue
    for attempt in range(200):  # network drops (e.g. a driver install) only pause it: the part file resumes
        r = subprocess.run([sys.executable, "-I", str(HERE / "fetch_zip_member.py"), URL,
                            f"pcap/capEC2AMAZ-O4EL3NG-{ip}", str(dst)], stdout=LOG, stderr=subprocess.STDOUT,
                           creationflags=0x08000000)
        if r.returncode == 0:
            break
        print("retry", ip, attempt, flush=True)
        time.sleep(60)
print("FETCH_DONE", flush=True)

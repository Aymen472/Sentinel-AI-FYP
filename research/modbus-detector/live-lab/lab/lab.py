"""Starts the simulated plant, the capture and the detector, and carries out the requests of the screen."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import numpy as np

from monitor import LiveMonitor, Stream
from net import DEVICES, NAMES, SWITCH, build, card, inside
from pk3io import R, V
from plant import write_json
from scenarios import SCENARIOS

HERE = Path(__file__).parent
STATE = Path(os.environ.get("LAB_STATE", "/state"))
REQUESTS = Path(os.environ.get("LAB_REQUESTS", "/requests"))
LEARN = int(os.environ.get("LAB_LEARN_SECONDS", "180"))
PROFILE = STATE / "profile.npz"


def role(name, *more):
    return subprocess.Popen(inside(name, sys.executable, str(HERE / "plant.py"), name, *more))


def capture():
    out, values = os.pipe()
    tap = subprocess.Popen(["tcpdump", "-Z", "root", "-i", SWITCH, "-U", "-s", "0", "-w", "-", "ip or arp"], stdout=subprocess.PIPE)
    reader = subprocess.Popen([str(HERE / "pk3live"), "/dev/fd/%d" % values], stdin=tap.stdout, stdout=subprocess.PIPE, pass_fds=[values])
    os.close(values)
    return tap, reader, Stream(reader.stdout, R), Stream(os.fdopen(out, "rb"), V)


class Lab:
    def __init__(self):
        self.monitor = LiveMonitor(LEARN)
        self.runs = []       # what the lab really did: the truth to compare the alerts with
        self.active = []
        if PROFILE.exists():
            with np.load(PROFILE) as f:
                if len(f["p"]) and f["p"].dtype == R:
                    self.monitor.load(f["p"], f["v"])

    def save(self):
        part = STATE / "profile.part.npz"
        np.savez_compressed(part, p=self.monitor.learned[0], v=self.monitor.learned[1])
        os.replace(part, PROFILE)

    def request(self, path):
        try:
            r = json.loads(path.read_text())
        except (OSError, ValueError):
            r = {}
        path.unlink(missing_ok=True)
        if not isinstance(r, dict):
            return
        if r.get("do") == "run" and r.get("name") in SCENARIOS and not self.active and self.monitor.model is not None:
            title, _, devices, attack = SCENARIOS[r["name"]]
            self.active = [subprocess.Popen(inside(d, sys.executable, str(HERE / "scenarios.py"), r["name"], d)) for d in devices]
            self.runs.append({"name": r["name"], "title": title, "attack": attack, "start": time.time(), "end": None})
        elif r.get("do") == "approve" and isinstance(r.get("id"), int):
            if self.monitor.approve(r["id"]):
                self.save()
        elif r.get("do") == "relearn" and not self.active:
            PROFILE.unlink(missing_ok=True)
            self.monitor, self.runs = LiveMonitor(LEARN), []

    def report(self, now):
        plant = {}
        for name in ("plc1", "plc2"):
            try:
                plant[name] = json.loads((STATE / (name + ".json")).read_text())["registers"]
            except (OSError, ValueError, KeyError):
                plant[name] = None
        m = self.monitor
        write_json(STATE / "status.json", {
            "simulation": True, "time": now, "learning": m.model is None, "progress": m.progress(now), "learn_seconds": LEARN,
            "judged_until": m.done, "packets": int(len(m.packets)), "late": m.late, "plant": plant,
            "devices": [{"name": n, "address": a, "title": t, "card": card(n)} for n, (a, t) in DEVICES.items()], "names": NAMES,
            "scenarios": [{"name": n, "title": t, "text": x, "attack": k} for n, (t, x, _, k) in SCENARIOS.items()],
            "running": self.runs[-1]["name"] if self.active else None, "runs": self.runs[-30:], "alerts": m.alerts[-200:]})


def main():
    build()
    programs = [role("plc1", str(STATE)), role("plc2", str(STATE)), role("server")]
    time.sleep(2)
    programs += [role("hmi"), role("office")]
    time.sleep(2)
    tap, reader, packets, values = capture()
    programs += [tap, reader]
    lab = Lab()
    while True:
        if dead := [p.args for p in programs if p.poll() is not None]:
            sys.exit("a part of the lab stopped: %s" % dead)
        now = time.time()
        lab.monitor.add(packets.take(), values.take())
        if lab.monitor.step(now):
            lab.save()
        if lab.active and all(p.poll() is not None for p in lab.active):
            lab.active, lab.runs[-1]["end"] = [], now
        for path in sorted(REQUESTS.glob("*.json"))[:20]:
            lab.request(path)
        lab.report(now)
        time.sleep(1)


if __name__ == "__main__":
    main()

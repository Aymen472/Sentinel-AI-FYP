"""The normal life of the simulated plant. Usage: plant.py plc1|plc2|hmi|server|office STATE_DIR"""
import http.server
import json
import os
import socketserver
import sys
import threading
import time
import urllib.request
from pathlib import Path

import modbus
from net import DEVICES

IP = {name: ip for name, (ip, _) in DEVICES.items()}
# Registers of the tank controller: 0 level (0.1 %), 1 pump runs, 2 inflow, 10 wanted level (0.1 %), 11 pump allowed
# Registers of the chlorine controller: 0 chlorine (0.01 mg/l), 1 valve (%), 10 wanted chlorine, 11 dosing allowed
TANK = {0: 600, 10: 600, 11: 1}
CHLORINE = {0: 50, 1: 20, 10: 50, 11: 1}


def tank_step(r):
    if r[11] == 0 or r[0] > r[10] + 20:
        r[1] = 0
    elif r[0] < r[10] - 20:
        r[1] = 1
    r[2] = 40 if r[1] else 0
    r[0] = min(1000, max(0, r[0] + (3 if r[1] else -2)))


def chlorine_step(r):
    r[1] = 0 if r[11] == 0 else min(100, max(0, 20 + 2 * (r[10] - r[0])))
    r[0] = min(500, max(0, r[0] + round((r[1] - 20) / 10)))


def controller(name, state):
    first, step = (TANK, tank_step) if name == "plc1" else (CHLORINE, chlorine_step)
    registers, lock = [0] * 40, threading.Lock()
    for k, x in first.items():
        registers[k] = x

    def process():
        while True:
            with lock:
                step(registers)
                now = registers[:12]
            write_json(state / (name + ".json"), {"time": time.time(), "registers": now})
            time.sleep(1)

    threading.Thread(target=process, daemon=True).start()
    modbus.serve(registers, lock)


def operator_station():
    """Reads both controllers every second, confirms the wanted level every 20 s and reports to the plant server."""
    n = 0
    links = {}
    while True:
        for plc in ("plc1", "plc2"):
            try:
                if plc not in links:
                    links[plc] = modbus.Client(IP[plc])
                values = links[plc].read(0, 12)
                if plc == "plc1" and n % 20 == 0:
                    links[plc].write(10, 600)
                if plc == "plc2" and n % 10 == 0:
                    fetch(IP["server"], "/report?chlorine=%d" % values[0])
            except (OSError, ValueError, ConnectionError):
                links.pop(plc, None)
        n += 1
        time.sleep(1)


def office():
    while True:
        fetch(IP["server"], "/today")
        time.sleep(4)


def fetch(host, path):
    try:
        urllib.request.urlopen("http://%s:8080%s" % (host, path), timeout=3).read()
    except OSError:
        pass


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"simulated plant server\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Greeting(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"simulated login service, no real access\r\n")
        self.request.settimeout(20)
        try:
            while self.request.recv(100):
                pass
        except OSError:
            pass


class Threaded(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


def server():
    for port in (22, 445):
        threading.Thread(target=Threaded(("0.0.0.0", port), Greeting).serve_forever, daemon=True).start()
    http.server.ThreadingHTTPServer(("0.0.0.0", 8080), Page).serve_forever()


def write_json(path, value):
    part = path.with_name(path.name + ".part")
    part.write_text(json.dumps(value))
    os.replace(part, path)


if __name__ == "__main__":
    role = sys.argv[1]
    if role in ("plc1", "plc2"):
        controller(role, Path(sys.argv[2]))
    else:
        {"hmi": operator_station, "server": server, "office": office}[role]()

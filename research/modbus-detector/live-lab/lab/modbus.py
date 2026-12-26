"""A very small Modbus/TCP client and server: functions 3 (read registers), 6 (write one) and 16 (write several)."""
import random
import socket
import socketserver
import struct
import time


def _read(sock, n):
    data = b""
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("closed")
        data += part
    return data


def read_frame(sock):
    tid, proto, length = struct.unpack(">HHH", _read(sock, 6))
    if proto or not 2 <= length <= 254:
        raise ConnectionError("not Modbus")
    body = _read(sock, length)
    return tid, body[0], body[1:]


def frame(tid, unit, pdu):
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


class Client:
    def __init__(self, host):
        self.sock = socket.create_connection((host, 502), timeout=5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.tid = 0

    def ask(self, pdu):
        self.tid = self.tid % 65535 + 1
        self.sock.sendall(frame(self.tid, 1, pdu))
        answer = read_frame(self.sock)[2]
        if answer[0] & 0x80:
            raise ValueError("Modbus exception %d" % answer[1])
        return answer

    def read(self, start, count):
        return struct.unpack(">%dH" % count, self.ask(struct.pack(">BHH", 3, start, count))[2:])

    def write(self, register, value):
        self.ask(struct.pack(">BHH", 6, register, value))

    def write_many(self, start, values):
        self.ask(struct.pack(">BHHB%dH" % len(values), 16, start, len(values), 2 * len(values), *values))


def serve(registers, lock):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                while True:
                    tid, unit, pdu = read_frame(self.request)
                    time.sleep(random.uniform(0.005, 0.015))  # a real controller answers once per scan cycle
                    self.request.sendall(frame(tid, unit, answer(registers, lock, pdu)))
            except (ConnectionError, OSError, struct.error):
                pass

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = daemon_threads = True

    Server(("0.0.0.0", 502), Handler).serve_forever()


def answer(registers, lock, pdu):
    function = pdu[0]
    if function not in (3, 6, 16):
        return bytes([function | 0x80, 1])
    start, x = struct.unpack(">HH", pdu[1:5])
    count = 1 if function == 6 else x
    if not 1 <= count <= 100 or start + count > len(registers):
        return bytes([function | 0x80, 2])
    with lock:
        if function == 3:
            return struct.pack(">BB%dH" % count, 3, 2 * count, *registers[start:start + count])
        if function == 6:
            registers[start] = x
            return pdu[:5]
        registers[start:start + count] = struct.unpack(">%dH" % count, pdu[6:6 + 2 * count])
        return pdu[:5]

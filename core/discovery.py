"""Finding your contacts on the local network.

A small broadcast says "someone is at this address". Only people who already have your
public key can tell that it is you; to everyone else it is random data. Nothing is trusted
because of a beacon: the real check is always the handshake.
"""
import hmac
import secrets
import socket
import threading

from .crypto import hmac256

PORT = 45555
MAGIC = b"SECB2"
INTERVAL = 8


def make_beacon(public: bytes, port: int) -> bytes:
    head = secrets.token_bytes(16) + port.to_bytes(2, "big")
    return MAGIC + head + hmac256(public, head)[:16]


def match_beacon(data: bytes, publics) -> tuple | None:
    """Returns (public, port) when the beacon belongs to one of `publics`."""
    if len(data) != len(MAGIC) + 34 or not data.startswith(MAGIC):
        return None
    head, tag = data[5:23], data[23:]
    for public in publics:
        if hmac.compare_digest(hmac256(public, head)[:16], tag):
            return public, int.from_bytes(head[16:], "big")
    return None


def local_addresses() -> list:
    """This PC's addresses, best first. UDP connect() only picks a route: nothing is sent."""
    found = []
    # The usual network, then Tailscale if it is running.
    for target in ("192.0.2.1", "100.100.100.100", "10.255.255.255", "192.168.255.255"):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.connect((target, 9))
                found.append(s.getsockname()[0])
            except OSError:
                pass
    try:
        found += [i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    except OSError:
        pass
    found = [a for a in dict.fromkeys(found) if not a.startswith(("127.", "0.", "169.254."))]
    return found[:4] or ["127.0.0.1"]


class Discovery:
    def __init__(self, public: bytes, port: int, contacts, on_found):
        self._public, self._port = public, port
        self._contacts, self._on_found = contacts, on_found
        self._stop = threading.Event()
        self._sock = None

    def start(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind(("", PORT))
            s.settimeout(1)
        except OSError:
            return          # chatting still works, only automatic finding does not
        self._sock = s
        threading.Thread(target=self._listen, daemon=True).start()
        threading.Thread(target=self._announce, daemon=True).start()

    def _announce(self):
        while not self._stop.is_set():
            try:
                self._sock.sendto(make_beacon(self._public, self._port), ("255.255.255.255", PORT))
            except OSError:
                pass        # offline right now
            self._stop.wait(INTERVAL)

    def _listen(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(256)
            except OSError:
                self._stop.wait(0.05)
                continue
            hit = match_beacon(data, self._contacts())
            if hit:
                self._on_found(hit[0], addr[0], hit[1])

    def stop(self):
        self._stop.set()
        if self._sock:
            self._sock.close()

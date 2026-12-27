"""The encrypted connection between two people.

Handshake (C = the side that connects, S = the side that listens):

    C -> S   magic, ephemeral key
    S -> C   magic, ephemeral key
    C -> S   encrypted: identity, name, signature, optional invite proof
    S -> C   encrypted: identity, name, signature

Both signatures cover both ephemeral keys and both identities, so nobody can sit
in the middle, and an old recording can never be replayed. The ephemeral
keys are thrown away afterwards: stealing an identity key later does not open
old conversations.
"""
import hashlib
import hmac
import json
import socket
import threading

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto import Identity, ID_LEN, b64d, b64e, hkdf, hmac256, raw_public, verify

MAGIC = b"SECCHAT\x02"
MAX_FRAME = 1_100_000
MAX_HANDSHAKE_FRAME = 4096
HANDSHAKE_TIMEOUT = 10
IDLE_TIMEOUT = 35          # a ping is sent every 10 seconds


class HandshakeError(Exception):
    """Message is safe to show to the user."""


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(min(n - len(buf), 262_144))
        if not chunk:
            raise ConnectionError("Connection closed")
        buf += chunk
    return bytes(buf)


def send_frame(sock, data: bytes):
    sock.sendall(len(data).to_bytes(4, "big") + data)


def recv_frame(sock, limit: int) -> bytes:
    size = int.from_bytes(recv_exact(sock, 4), "big")
    if not 0 < size <= limit:
        raise ConnectionError("Invalid frame size")
    return recv_exact(sock, size)


def _nonce(counter: int) -> bytes:
    return counter.to_bytes(12, "big")


class SecureLink:
    """An authenticated connection. Counters make replay and reordering impossible."""

    def __init__(self, sock, send_key, recv_key, peer_id, peer_name, peer_port, initiator):
        self.sock = sock
        self._tx, self._rx = AESGCM(send_key), AESGCM(recv_key)
        self._tx_n = self._rx_n = 0
        self._lock = threading.Lock()
        self.peer_id = peer_id
        self.peer_name = peer_name
        self.peer_port = peer_port
        self.initiator = initiator      # True when we opened the connection
        self.closed = False

    def send(self, data: bytes):
        with self._lock:
            if self.closed:
                raise ConnectionError("Connection closed")
            frame = self._tx.encrypt(_nonce(self._tx_n), data, None)
            self._tx_n += 1
            try:
                send_frame(self.sock, frame)
            except OSError:
                # A half-sent frame cannot be repaired, so the link is over.
                self.close()
                raise

    def recv(self) -> bytes:
        data = self._rx.decrypt(_nonce(self._rx_n), recv_frame(self.sock, MAX_FRAME), None)
        self._rx_n += 1
        return data

    def close(self):
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()


def _hash(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(len(p).to_bytes(4, "big") + p)
    return h.digest()


def _exchange(sock, client: bool):
    """Swap ephemeral keys. Returns (shared secret, transcript hash)."""
    eph = X25519PrivateKey.generate()
    mine = MAGIC + raw_public(eph)
    if client:
        send_frame(sock, mine)
    theirs = recv_frame(sock, MAX_HANDSHAKE_FRAME)
    if theirs[:-32] != MAGIC:
        raise HandshakeError("The other side is not running a compatible version")
    if not client:
        send_frame(sock, mine)
    shared = eph.exchange(X25519PublicKey.from_public_bytes(theirs[-32:]))
    return shared, _hash(b"hello", *((mine, theirs) if client else (theirs, mine)))


def _open_json(key: bytes, frame: bytes, aad: bytes) -> dict:
    data = json.loads(AESGCM(key).decrypt(_nonce(0), frame, aad))
    if not isinstance(data, dict):
        raise ValueError("Bad handshake message")
    return data


def _peer(data: dict) -> tuple:
    public, port = b64d(data["id"]), data["port"]
    if len(public) != ID_LEN or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("Bad identity")
    return public, str(data["name"]), port


def _guard(sock, step):
    """Run a handshake step; anything unexpected becomes a readable HandshakeError."""
    old = sock.gettimeout()
    # One deadline for the whole handshake, so a peer sending one byte at a time
    # cannot hold a slot forever.
    timer = threading.Timer(HANDSHAKE_TIMEOUT * 2, sock.close)
    timer.daemon = True
    timer.start()
    sock.settimeout(HANDSHAKE_TIMEOUT)
    try:
        link = step()
        sock.settimeout(old)
        return link
    except HandshakeError:
        raise
    except OSError as e:
        raise HandshakeError("The connection was lost while connecting") from e
    except Exception as e:
        raise HandshakeError("Could not verify the other side") from e
    finally:
        timer.cancel()


def client_handshake(sock, me: Identity, name: str, port: int, server_id: bytes,
                     invite_secret: bytes | None = None) -> SecureLink:
    def step():
        shared, th = _exchange(sock, True)
        keys = hkdf(shared, th, b"handshake", 64)
        msg = {"id": b64e(me.public), "name": name, "port": port,
               "sig": b64e(me.sign(_hash(b"client", th, me.public, server_id)))}
        if invite_secret:
            msg["invite"] = b64e(hmac256(invite_secret, _hash(b"invite", th, me.public)))
        first = AESGCM(keys[:32]).encrypt(_nonce(0), json.dumps(msg).encode(), th)
        send_frame(sock, first)

        second = recv_frame(sock, MAX_HANDSHAKE_FRAME)
        reply = _open_json(keys[32:], second, th)
        if not reply.get("ok"):
            raise HandshakeError(
                "The invite was already used, has expired, or was cancelled"
                if invite_secret else "The other side does not have you as a contact")
        peer_id, peer_name, peer_port = _peer(reply)
        if peer_id != server_id:
            raise HandshakeError("Someone else answered at this address")
        verify(peer_id, b64d(reply["sig"]), _hash(b"server", th, peer_id, me.public, first))
        traffic = hkdf(shared, _hash(th, first, second), b"traffic", 64)
        return SecureLink(sock, traffic[:32], traffic[32:], peer_id, peer_name, peer_port, True)
    return _guard(sock, step)


def server_handshake(sock, me: Identity, name: str, port: int, authorize) -> SecureLink:
    """`authorize(peer_id, peer_name, check_invite) -> bool` decides who gets in.

    `check_invite(secret)` tells whether the peer proved knowledge of that invite.
    """
    def step():
        shared, th = _exchange(sock, False)
        keys = hkdf(shared, th, b"handshake", 64)
        first = recv_frame(sock, MAX_HANDSHAKE_FRAME)
        msg = _open_json(keys[:32], first, th)
        peer_id, peer_name, peer_port = _peer(msg)
        verify(peer_id, b64d(msg["sig"]), _hash(b"client", th, peer_id, me.public))
        proof = b64d(msg.get("invite", ""))

        def check_invite(secret: bytes) -> bool:
            return hmac.compare_digest(proof, hmac256(secret, _hash(b"invite", th, peer_id)))

        ok = authorize(peer_id, peer_name, check_invite)
        reply = {"ok": False}
        if ok:
            reply = {"ok": True, "id": b64e(me.public), "name": name, "port": port,
                     "sig": b64e(me.sign(_hash(b"server", th, me.public, peer_id, first)))}
        second = AESGCM(keys[32:]).encrypt(_nonce(0), json.dumps(reply).encode(), th)
        send_frame(sock, second)
        if not ok:
            raise HandshakeError("An unknown person tried to connect")
        traffic = hkdf(shared, _hash(th, first, second), b"traffic", 64)
        return SecureLink(sock, traffic[32:], traffic[:32], peer_id, peer_name, peer_port, False)
    return _guard(sock, step)

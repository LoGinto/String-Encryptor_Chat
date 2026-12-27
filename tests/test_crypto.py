import socket
import threading

import pytest

from core import crypto, sealed
from core.discovery import make_beacon, match_beacon
from core.crypto import Identity, Invite
from core.protocol import HandshakeError, client_handshake, recv_frame, send_frame, server_handshake


def shake(server, claimed, authorize, secret=None, client=None):
    """Runs both halves over a local socket pair. Returns (client result, server result)."""
    a, b = socket.socketpair()
    out = {}

    def run(side, fn):
        try:
            out[side] = fn()
        except HandshakeError as e:
            out[side] = e
    client = client or Identity()
    t = threading.Thread(target=run, args=("s", lambda: server_handshake(
        b, server, "S", 2, authorize)))
    t.start()
    run("c", lambda: client_handshake(a, client, "C", 1, claimed, secret))
    if isinstance(out["c"], Exception):
        a.close()
    t.join(15)
    return out["c"], out["s"]


def test_handshake_and_link():
    s, me = Identity(), Identity()
    c, srv = shake(s, s.public, lambda *a: True, client=me)
    assert srv.peer_id == me.public and c.peer_id == s.public
    c.send(b"hi")
    srv.send(b"yo")
    assert srv.recv() == b"hi" and c.recv() == b"yo"


def test_replay_and_reflection_rejected():
    s = Identity()
    c, srv = shake(s, s.public, lambda *a: True)
    c.send(b"one")
    frame = recv_frame(srv.sock, 1000)
    send_frame(c.sock, frame)
    assert srv.recv() == b"one"
    send_frame(c.sock, frame)
    with pytest.raises(Exception):
        srv.recv()
    send_frame(srv.sock, frame)
    with pytest.raises(Exception):
        c.recv()


def test_impostor_host_is_rejected():
    real, fake = Identity(), Identity()
    c, s = shake(fake, real.public, lambda *a: True)
    assert isinstance(c, HandshakeError)


def test_relaying_attacker_cannot_join():
    """An attacker who re-encrypts between both sides fails: signatures cover the ephemerals."""
    real, attacker = Identity(), Identity()
    attacker.public = real.public        # claims to be the real host, without its keys
    c, s = shake(attacker, real.public, lambda *a: True)
    assert isinstance(c, HandshakeError)


def test_invite_proof():
    s, secret = Identity(), b"x" * 16
    allow = lambda pid, name, check: check(secret)       # noqa: E731
    assert not isinstance(shake(s, s.public, allow, secret)[0], Exception)
    assert isinstance(shake(s, s.public, allow, b"y" * 16)[0], HandshakeError)
    assert isinstance(shake(s, s.public, allow, None)[0], HandshakeError)


def test_invite_code():
    inv = Invite(b"s" * 16, Identity().public, 5555, ["192.168.1.5", "example.com"])
    code = inv.encode()
    assert Invite.decode(f"  {code[:30]}\n{code[30:]} ") == inv
    for bad in (code[:-1], code[:40] + ("A" if code[40] != "A" else "B") + code[41:], "", "SEC2-é"):
        with pytest.raises(ValueError):
            Invite.decode(bad)


def test_sealed_for_person():
    me, bob, eve = Identity(), Identity(), Identity()
    text = "Long message 😀\n" * 5000
    box = sealed.seal_for(me, bob.public, text)
    opened = sealed.open_sealed(bob, "Hey, read this:\n" + box + "\nbye")
    assert opened.text == text and opened.sender == me.public
    with pytest.raises(ValueError):
        sealed.open_sealed(eve, box)


def test_sealed_with_password():
    box = sealed.seal_password("pass", "")
    assert sealed.needs_password(box)
    assert sealed.open_sealed(Identity(), box, "pass").text == ""
    with pytest.raises(ValueError, match="Wrong password"):
        sealed.open_sealed(Identity(), box, "nope")
    with pytest.raises(ValueError):
        sealed.open_sealed(Identity(), "garbage")


def test_keys_codes_and_passwords():
    a, b = Identity().public, Identity().public
    assert crypto.decode_key(crypto.encode_key(a)) == a
    assert crypto.safety_code(a, b) == crypto.safety_code(b, a) != crypto.safety_code(a, a)
    assert crypto.password_strength("abc")[1] == "Weak"
    assert crypto.password_strength(crypto.generate_password())[1] == "Strong"


def test_beacon_only_readable_by_contacts():
    a, b = Identity().public, Identity().public
    beacon = make_beacon(a, 5555)
    assert match_beacon(beacon, [b, a]) == (a, 5555)
    assert match_beacon(beacon, [b]) is None
    assert a[:16] not in beacon

import os
import socket
import threading
import time

import pytest

from conftest import Person, wait_for
from core import engine as engine_module


def file_msg(person, cid):
    return next((m for m in person.engine.messages(cid) if m["kind"] == "file"), None)


def test_messages_ticks_and_burst(pair):
    a, b = pair
    sent = [f"message {i} 😀" for i in range(300)] + ["x" * 100_000]
    for text in sent:
        a.engine.send_text(b.cid, text)
    wait_for(lambda: b.texts(a.cid) == sent)
    wait_for(lambda: all(m["status"] == "delivered" for m in a.engine.messages(b.cid)))
    assert b.engine.contacts()[0]["unread"] == 301
    b.engine.mark_read(a.cid)
    wait_for(lambda: all(m["status"] == "read" for m in a.engine.messages(b.cid)))
    b.engine.typing(a.cid)
    wait_for(lambda: ("typing", {"cid": b.cid, "on": True}) in a.events)
    assert a.engine.safety_code(b.cid) == b.engine.safety_code(a.cid)


def test_invite_works_once(pair, tmp_path):
    a, b = pair
    code = a.engine.create_invite()
    c, d = Person(tmp_path / "c", "bob"), Person(tmp_path / "d", "Dave")
    c.engine.accept_invite(code)
    wait_for(lambda: any(k == "paired" and e["clash"] for k, e in a.events))    # second "bob"
    with pytest.raises(ValueError, match="already used"):
        d.engine.accept_invite(code)
    with pytest.raises(ValueError, match="own invite"):
        a.engine.accept_invite(a.engine.create_invite())
    c.engine.stop()
    d.engine.stop()


def test_offline_messages_arrive_after_restart(pair):
    a, b = pair
    b.engine.stop()
    wait_for(lambda: not a.engine.online(b.cid))
    a.engine.send_text(b.cid, "while you were away")
    a.engine.stop()
    a.restart()
    assert a.texts(b.cid) == ["while you were away"]
    b.restart()
    wait_for(lambda: b.texts(a.cid) == ["while you were away"], 20)
    wait_for(lambda: a.engine.messages(b.cid)[0]["status"] == "delivered")


def test_reconnects_after_dropped_connection(pair):
    a, b = pair
    for i in range(5):
        a.engine.sessions[b.cid].link.close()
        a.engine.send_text(b.cid, str(i))
        wait_for(lambda: b.texts(a.cid) == [str(n) for n in range(i + 1)])
    time.sleep(1.5)
    assert a.engine.online(b.cid) and b.engine.online(a.cid)


def test_file_transfer(pair, tmp_path):
    a, b = pair
    src = tmp_path / "photo.bin"
    src.write_bytes(os.urandom(5_000_000))
    for n, name in enumerate(["photo.bin", "photo (1).bin"], 1):
        a.engine.send_file(b.cid, src)
        msg = wait_for(lambda: len(b.engine.messages(a.cid)) == n and b.engine.messages(a.cid)[-1])
        b.engine.accept_file(a.cid, msg["id"])
        wait_for(lambda: msg["status"] == "done")
        wait_for(lambda: a.engine.messages(b.cid)[-1]["status"] == "done")
        assert (tmp_path / "b/downloads" / name).read_bytes() == src.read_bytes()
    empty = tmp_path / "empty"
    empty.touch()
    a.engine.send_file(b.cid, empty)
    msg = wait_for(lambda: len(b.engine.messages(a.cid)) == 3 and b.engine.messages(a.cid)[-1])
    b.engine.accept_file(a.cid, msg["id"])
    wait_for(lambda: msg["status"] == "done")


def test_file_resumes_after_disconnect(pair, tmp_path, monkeypatch):
    a, b = pair
    real = engine_module.Session._send_piece
    monkeypatch.setattr(engine_module.Session, "_send_piece",
                        lambda s, up: (time.sleep(0.01), real(s, up)))
    src = tmp_path / "big.bin"
    src.write_bytes(os.urandom(20_000_000))
    a.engine.send_file(b.cid, src)
    msg = wait_for(lambda: file_msg(b, a.cid))
    b.engine.accept_file(a.cid, msg["id"])
    for _ in range(2):
        mark = msg["done"]
        wait_for(lambda: msg["done"] > mark + 1_000_000)
        a.engine.send_text(b.cid, "still chatting")
        a.engine.sessions[b.cid].link.close()
    wait_for(lambda: msg["status"] == "done", 30)
    assert (tmp_path / "b/downloads/big.bin").read_bytes() == src.read_bytes()
    assert len(os.listdir(tmp_path / "b/downloads")) == 1
    assert b.texts(a.cid) == ["still chatting"] * 2


def test_replaced_connection_cannot_claim_a_transfer(pair, tmp_path):
    a, b = pair
    src = tmp_path / "f.bin"
    src.write_bytes(b"x" * 1000)
    out = a.engine.send_file(b.cid, src)
    msg = wait_for(lambda: file_msg(b, a.cid))
    wait_for(lambda: out["status"] == "offered")
    old_a, old_b = a.engine.sessions[b.cid], b.engine.sessions[a.cid]
    old_a.link.close()
    wait_for(lambda: a.engine.sessions.get(b.cid) not in (None, old_a)
             and b.engine.sessions.get(a.cid) not in (None, old_b))
    wait_for(lambda: out["status"] == "offered")
    a.engine._on_message(old_a, {"t": "accept", "id": out["id"], "start": 0})
    assert out["status"] == "offered"
    msg["status"] = "waiting"
    b.engine._on_message(old_b, {"t": "file", "id": out["id"], "name": "f", "size": 1000, "ts": 0})
    assert msg["status"] == "waiting"
    msg["status"] = "offered"
    b.engine.accept_file(a.cid, msg["id"])
    wait_for(lambda: out["status"] == msg["status"] == "done")


def test_file_decline_and_cancel(pair, tmp_path, monkeypatch):
    a, b = pair
    real = engine_module.Session._send_piece
    monkeypatch.setattr(engine_module.Session, "_send_piece",
                        lambda s, up: (time.sleep(0.02), real(s, up)))
    src = tmp_path / "f.bin"
    src.write_bytes(os.urandom(20_000_000))
    out = a.engine.send_file(b.cid, src)
    msg = wait_for(lambda: file_msg(b, a.cid))
    b.engine.cancel_file(a.cid, msg["id"])
    wait_for(lambda: out["status"] == "cancelled")
    for canceller in (a, b):
        out = a.engine.send_file(b.cid, src)
        msg = wait_for(lambda: (m := b.engine.messages(a.cid)[-1])["id"] == out["id"] and m)
        b.engine.accept_file(a.cid, msg["id"])
        wait_for(lambda: msg["done"] > 500_000)
        canceller.engine.cancel_file(b.cid if canceller is a else a.cid, out["id"])
        wait_for(lambda: out["status"] == msg["status"] == "cancelled")
    assert os.listdir(tmp_path / "b/downloads") == []
    a.engine.send_text(b.cid, "link still fine")
    wait_for(lambda: b.texts(a.cid) == ["link still fine"])


def test_removed_contact_cannot_return(pair):
    a, b = pair
    a.engine.remove_contact(b.cid)
    wait_for(lambda: not b.engine.online(a.cid))
    time.sleep(1.5)
    assert not a.engine.contacts() and not b.engine.online(a.cid)


def test_garbage_and_silent_connections(pair):
    a, b = pair
    socks = []
    for junk in (b"GET / HTTP/1.1\r\n\r\n", b"\xff" * 5000, b""):
        s = socket.create_connection(("127.0.0.1", a.engine.port))
        s.sendall(junk)
        socks.append(s)
    a.engine.send_text(b.cid, "ok")
    wait_for(lambda: b.texts(a.cid) == ["ok"])
    for s in socks:
        s.close()


def test_both_dial_at_once_settles_on_one_link(pair):
    a, b = pair
    for _ in range(10):
        a.engine.sessions[b.cid].link.close()
        ts = [threading.Thread(target=lambda p=p, c=c: p.engine._found(
            __import__("core.crypto", fromlist=["x"]).b64d(c), "127.0.0.1",
            (b if p is a else a).engine.port)) for p, c in ((a, b.cid), (b, a.cid))]
        [t.start() for t in ts]
        [t.join() for t in ts]
        wait_for(lambda: a.engine.online(b.cid) and b.engine.online(a.cid))
    time.sleep(1)
    a.engine.send_text(b.cid, "x")
    b.engine.send_text(a.cid, "y")
    wait_for(lambda: sorted(b.texts(a.cid)) == ["x", "y"] == sorted(a.texts(b.cid)))

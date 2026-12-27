"""The messenger itself: contacts, connections, delivery and files.

Both versions of the app use this class. It reports what happens through one callback,
`on_event(kind, data)`, which is called from background threads:

    contacts        the contact list or someone's status changed
    message         new message            {cid, msg}
    update          a message changed      {cid, msg}
    typing          someone is typing      {cid, on}
    paired          someone used an invite {cid, name, clash}
    error           something went wrong   {text}
"""
import hashlib
import json
import os
import random
import re
import secrets
import socket
import threading
import time
from collections import deque
from pathlib import Path

from .crypto import Invite, b64d, b64e, safety_code
from .discovery import Discovery, local_addresses
from .protocol import (IDLE_TIMEOUT, HandshakeError, SecureLink, client_handshake,
                       server_handshake)
from .store import History, Profile, clean_filename, clean_name, clean_text

MAX_TEXT = 100_000
CHUNK = 128 * 1024
PING_EVERY = 10
INVITE_HOURS = 24
MAX_PENDING = 16
_JSON, _DATA = b"\x00", b"\x01"
_MSG_ID = re.compile(r"[0-9a-f]{32}")


def new_id() -> str:
    return secrets.token_hex(16)


class _Upload:
    def __init__(self, msg: dict, start: int):
        self.msg, self.start, self.pos = msg, start, 0
        self.file = open(msg["path"], "rb")
        self.sha = hashlib.sha256()


class _Download:
    def __init__(self, msg: dict, part: Path):
        self.msg, self.part = msg, part
        self.sha = hashlib.sha256()
        self.pos = 0
        if part.exists():               # continue where the last connection stopped
            with open(part, "rb") as f:
                while block := f.read(1 << 20):
                    self.sha.update(block)
                    self.pos += len(block)
        if self.pos > msg["size"]:
            part.unlink()
            self.sha, self.pos = hashlib.sha256(), 0
        self.file = open(part, "ab")


class Session:
    """One live connection. A single writer thread sends everything, so a big file never
    blocks the interface and chat messages slip in between its pieces."""

    def __init__(self, engine: "Engine", cid: str, link: SecureLink):
        self.engine, self.cid, self.link = engine, cid, link
        self.queue = deque()
        self.uploads: deque = deque()
        self.downloads: dict = {}
        self.cond = threading.Condition()

    def post(self, **msg):
        with self.cond:
            self.queue.append(_JSON + json.dumps(msg).encode())
            self.cond.notify()

    def upload(self, up: _Upload):
        with self.cond:
            self.uploads.append(up)
            self.cond.notify()

    def drop_upload(self, mid: str):
        with self.cond:
            for up in [u for u in self.uploads if u.msg["id"] == mid]:
                self.uploads.remove(up)
                up.file.close()

    def close(self):
        self.link.close()
        with self.cond:
            self.cond.notify()

    def write_loop(self):
        try:
            while not self.link.closed:
                up = None
                with self.cond:
                    if not self.queue and not self.uploads:
                        if not self.cond.wait(PING_EVERY):
                            self.queue.append(_JSON + b'{"t":"ping"}')
                        if self.link.closed:
                            return
                    if self.queue:
                        data = self.queue.popleft()
                    elif self.uploads:
                        up = self.uploads[0]
                        self.uploads.rotate(-1)
                    else:
                        continue
                if up is None:
                    self.link.send(data)
                else:
                    self._send_piece(up)
        except (OSError, ValueError):
            pass
        finally:
            self.link.close()

    def _send_piece(self, up: _Upload):
        msg = up.msg
        try:
            block = up.file.read(CHUNK)
        except (OSError, ValueError):       # unreadable, or cancelled a moment ago
            if msg["status"] == "sending" and not self.link.closed:
                self.drop_upload(msg["id"])
                self.post(t="cancel", id=msg["id"])
                self.engine._file_state(self.cid, msg, "failed")
            return
        if block:
            up.sha.update(block)
            skip = max(0, min(len(block), up.start - up.pos))
            up.pos += len(block)
            if skip < len(block):
                self.link.send(_DATA + bytes.fromhex(msg["id"]) + block[skip:])
                self.engine._progress(self.cid, msg, up.pos)
        else:
            self.drop_upload(msg["id"])
            self.link.send(_JSON + json.dumps(
                {"t": "end", "id": msg["id"], "sha": up.sha.hexdigest()}).encode())


class Engine:
    def __init__(self, profile: Profile, on_event, discover: bool = True):
        self.profile, self.me = profile, profile.identity
        self.on_event = on_event
        self.history = History(profile, profile.settings["history"])
        self.lock = threading.RLock()
        self.sessions: dict = {}
        self.port = 0
        self._running = False
        self._discover = discover
        self._wake: dict = {}
        self._pending = threading.Semaphore(MAX_PENDING)
        self._last_progress: dict = {}
        self._last_typing: dict = {}
        self._server = self._discovery = None
        for cid in profile.contacts:
            self._recover(cid)

    # ------------------------------------------------------------ start / stop
    def start(self):
        self._running = True
        self._server = self._listen()
        self.port = self._server.getsockname()[1]
        threading.Thread(target=self._accept_loop, daemon=True).start()
        for cid in list(self.profile.contacts):
            self._start_dialer(cid)
        if self._discover:
            self._discovery = Discovery(self.me.public, self.port,
                                        lambda: [b64d(c) for c in list(self.profile.contacts)],
                                        self._found)
            self._discovery.start()

    def _listen(self):
        want = self.profile.settings["port"]
        dual = socket.has_dualstack_ipv6()
        error = None
        for port in [*range(want, min(want + 10, 65536)), 0]:
            for v6 in ((True, False) if dual else (False,)):
                s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
                try:
                    if os.name == "nt":
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    else:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    if v6:
                        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                    s.bind(("", port))
                    s.listen(16)
                    return s
                except OSError as e:
                    error = e
                    s.close()
        raise error

    def stop(self):
        self._running = False
        if self._discovery:
            self._discovery.stop()
        if self._server:
            try:
                self._server.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self._server.close()
        with self.lock:
            sessions = list(self.sessions.values())
            for event in self._wake.values():
                event.set()
        for s in sessions:
            s.close()
        # Give the reader threads a moment to finish their last write to the history.
        deadline = time.time() + 2
        while self.sessions and time.time() < deadline:
            time.sleep(0.02)
        self.history.close()
        self.profile.close()

    def _emit(self, kind: str, **data):
        self.on_event(kind, data)

    # ------------------------------------------------------------ contacts
    def contacts(self) -> list:
        """Newest conversation first."""
        with self.lock:
            result = []
            for cid, c in self.profile.contacts.items():
                msgs = self.history.chat(cid)
                last = next(reversed(msgs.values()), None)
                result.append({
                    "id": cid, "name": c.get("alias") or c["name"], "verified": c["verified"],
                    "online": cid in self.sessions, "last": last,
                    "unread": sum(1 for m in msgs.values() if not m["out"] and not m["seen"]),
                    "when": last["ts"] if last else c["added"]})
        return sorted(result, key=lambda c: -c["when"])

    def name_of(self, cid: str) -> str:
        c = self.profile.contacts.get(cid)
        return (c.get("alias") or c["name"]) if c else "Unknown"

    def online(self, cid: str) -> bool:
        return cid in self.sessions

    def messages(self, cid: str) -> list:
        with self.lock:
            return list(self.history.chat(cid).values())

    def safety_code(self, cid: str) -> str:
        return safety_code(self.me.public, b64d(cid))

    def set_verified(self, cid: str, on: bool):
        self._edit_contact(cid, verified=on)

    def rename(self, cid: str, alias: str):
        self._edit_contact(cid, alias=clean_name(alias, ""))

    def _edit_contact(self, cid: str, **values):
        with self.lock:
            if cid not in self.profile.contacts:
                return
            self.profile.contacts[cid].update(values)
            self.profile.save()
        self._emit("contacts")

    def remove_contact(self, cid: str):
        with self.lock:
            self.profile.contacts.pop(cid, None)
            self.profile.save()
            self.history.forget(cid)
            session = self.sessions.get(cid)
            event = self._wake.pop(cid, None)
        if event:
            event.set()
        if session:
            session.close()
        self._emit("contacts")

    def clear_chat(self, cid: str):
        with self.lock:
            session = self.sessions.get(cid)
            if session and (session.uploads or session.downloads):
                raise ValueError("Wait for the file transfer to finish first")
            self.history.forget(cid)
        self._emit("contacts")

    def _add_contact(self, public: bytes, name: str, host: str, port: int) -> str:
        """Call with the lock held."""
        cid = b64e(public)
        contacts = self.profile.contacts
        if cid not in contacts:
            contacts[cid] = {"name": clean_name(name), "alias": "", "hosts": [],
                             "verified": False, "added": time.time()}
        self._remember_host(cid, host, port)
        return cid

    def _remember_host(self, cid: str, host: str, port: int) -> bool:
        with self.lock:
            contact = self.profile.contacts.get(cid)
            if not contact or not port:
                return False
            entry, hosts = [host, port], contact["hosts"]
            if hosts and hosts[0] == entry:
                return False
            contact["hosts"] = [entry, *(h for h in hosts if h != entry)][:6]
            self.profile.save()
            return True

    def _clash(self, cid: str) -> bool:
        """A new key under a familiar name is how an impostor would look."""
        name = self.profile.contacts[cid]["name"].casefold()
        return any(other != cid and name in (c["name"].casefold(), c.get("alias", "").casefold())
                   for other, c in self.profile.contacts.items())

    # ------------------------------------------------------------ settings
    @property
    def name(self) -> str:
        return self.profile.data["name"]

    def set_name(self, name: str):
        with self.lock:
            self.profile.data["name"] = clean_name(name, self.name)
            self.profile.save()
            sessions = list(self.sessions.values())
        for s in sessions:
            s.post(t="name", name=self.name)

    def set_setting(self, key: str, value):
        with self.lock:
            self.profile.settings[key] = value
            self.profile.save()
            if key == "history":
                self.history.enable(value)

    # ------------------------------------------------------------ invites
    def create_invite(self) -> str:
        secret = secrets.token_bytes(16)
        hosts = local_addresses()
        external = self.profile.settings["external_host"].strip()
        if external:
            hosts.insert(0, external)
        with self.lock:
            now = time.time()
            keep = [i for i in self.profile.data["invites"] if i["expires"] > now][-9:]
            keep.append({"secret": b64e(secret), "expires": now + INVITE_HOURS * 3600})
            self.profile.data["invites"] = keep
            self.profile.save()
        return Invite(secret, self.me.public, self.port, hosts).encode()

    def accept_invite(self, code: str) -> str:
        """Connects to the person who made the code. Blocks for a few seconds."""
        invite = Invite.decode(code)
        if invite.public == self.me.public:
            raise ValueError("This is your own invite. Send it to your friend")
        problem = None
        for host in invite.hosts:
            try:
                link = self._dial(host, invite.port, invite.public, invite.secret)
            except HandshakeError as e:
                problem = e
                continue
            except OSError:
                continue
            with self.lock:
                new = b64e(invite.public) not in self.profile.contacts
                cid = self._add_contact(invite.public, link.peer_name, host, invite.port)
                clash = new and self._clash(cid)
                self.profile.save()
            self._attach(cid, link)
            self._start_dialer(cid)
            self._emit("paired", cid=cid, name=self.name_of(cid), clash=clash)
            return cid
        raise ValueError(str(problem) if problem else
                         "Could not reach your friend. Is their app open? On different networks "
                         "you both need Tailscale, or your friend has to forward a port")

    def _authorize(self, peer_id: bytes, peer_name: str, check_invite) -> bool:
        cid = b64e(peer_id)
        with self.lock:
            now = time.time()
            known = cid in self.profile.contacts
            for item in self.profile.data["invites"]:
                if item["expires"] > now and check_invite(b64d(item["secret"])):
                    self.profile.data["invites"].remove(item)     # one invite, one friend
                    if not known:
                        self._add_contact(peer_id, peer_name, "", 0)
                    self.profile.save()
                    return True
            return known

    # ------------------------------------------------------------ connections
    def _dial(self, host: str, port: int, server_id: bytes, secret=None) -> SecureLink:
        sock = socket.create_connection((host, port), timeout=4)
        try:
            return client_handshake(sock, self.me, self.name, self.port, server_id, secret)
        except BaseException:
            sock.close()
            raise

    def _accept_loop(self):
        while self._running:
            try:
                sock, addr = self._server.accept()
            except OSError:
                if self._running:
                    time.sleep(0.2)
                continue
            if not self._pending.acquire(blocking=False):
                sock.close()
                continue
            threading.Thread(target=self._welcome, args=(sock, addr[0]), daemon=True).start()

    def _welcome(self, sock, host: str):
        with self.lock:
            before = set(self.profile.contacts)
        try:
            link = server_handshake(sock, self.me, self.name, self.port, self._authorize)
        except HandshakeError:
            sock.close()
            return
        finally:
            self._pending.release()
        cid = b64e(link.peer_id)
        self._remember_host(cid, host.removeprefix("::ffff:"), link.peer_port)
        self._attach(cid, link)
        if cid not in before and cid in self.profile.contacts:
            self._start_dialer(cid)
            self._emit("paired", cid=cid, name=self.name_of(cid), clash=self._clash(cid))

    def _attach(self, cid: str, link: SecureLink):
        """Make this the contact's connection, unless a better one already exists."""
        with self.lock:
            contact = self.profile.contacts.get(cid)
            if not contact or not self._running:
                link.close()
                return
            old = self.sessions.get(cid)
            if old and not old.link.closed and old.link.initiator != link.initiator:
                # Both sides dialed at once. Both keep the one opened by the lower key.
                if link.initiator != (self.me.public < link.peer_id):
                    link.close()
                    return
            link.sock.settimeout(IDLE_TIMEOUT)
            session = self.sessions[cid] = Session(self, cid, link)
            name = clean_name(link.peer_name)
            if name != contact["name"]:
                contact["name"] = name
                self.profile.save()
            if old:
                self._release_files(old)
                old.close()
                self._recover(cid)
            self._sync(session)
        threading.Thread(target=session.write_loop, daemon=True).start()
        threading.Thread(target=self._read_loop, args=(session,), daemon=True).start()
        self._emit("contacts")

    def _sync(self, session: Session):
        """Deliver everything that was waiting for this person to come online."""
        unread_receipts = []
        for msg in self.history.chat(session.cid).values():
            if msg["out"] and msg["status"] in ("queued", "sending", "offered"):
                msg["status"] = "queued"
                self._transmit(session, msg)
            elif not msg["out"] and msg["seen"] and not msg.get("told"):
                unread_receipts.append(msg)
        self._send_read(session, unread_receipts)

    def _transmit(self, session: Session, msg: dict):
        if msg["kind"] == "text":
            session.post(t="msg", id=msg["id"], text=msg["text"], ts=msg["ts"])
        else:
            session.post(t="file", id=msg["id"], name=msg["name"], size=msg["size"], ts=msg["ts"])

    def _start_dialer(self, cid: str):
        with self.lock:
            if cid in self._wake or not self._running:
                return
            event = self._wake[cid] = threading.Event()
        threading.Thread(target=self._dial_loop, args=(cid, event), daemon=True).start()

    def _dial_loop(self, cid: str, wake: threading.Event):
        delay = 2.0
        wait = random.uniform(0, 0.5)
        while True:
            if wake.wait(wait):
                delay = 2.0
            wake.clear()
            with self.lock:
                if not self._running or self._wake.get(cid) is not wake:
                    return
                if cid in self.sessions:
                    wait = 60
                    continue
                hosts = list(self.profile.contacts[cid]["hosts"])
            for host, port in hosts:
                try:
                    link = self._dial(host, port, b64d(cid))
                except (OSError, HandshakeError):
                    continue
                self._remember_host(cid, host, port)
                self._attach(cid, link)
                break
            delay = min(delay * 1.6, 45)
            wait = 1 if cid in self.sessions else delay * random.uniform(0.8, 1.2)

    def _found(self, public: bytes, host: str, port: int):
        """A contact's beacon was heard on the local network."""
        cid = b64e(public)
        if cid in self.sessions:
            return
        self._remember_host(cid, host, port)
        event = self._wake.get(cid)
        if event:
            event.set()

    def _read_loop(self, session: Session):
        try:
            while True:
                data = session.link.recv()
                if data[:1] == _DATA:
                    self._on_data(session, data[1:17].hex(), data[17:])
                elif data[:1] == _JSON:
                    with self.lock:
                        self._on_message(session, json.loads(data[1:]))
        except Exception:
            pass        # closed, timed out or sent nonsense: the link is over either way
        self._detach(session)

    def _detach(self, session: Session):
        session.close()
        cid = session.cid
        with self.lock:
            self._release_files(session)
            current = self.sessions.get(cid) is session
            if current:
                del self.sessions[cid]
                changed = []
                if cid in self.profile.contacts:
                    changed = self._recover(cid)
            event = self._wake.get(cid)
        if current:
            for msg in changed:
                self._emit("update", cid=cid, msg=msg)
            self._emit("typing", cid=cid, on=False)
            self._emit("contacts")
            if event:
                event.set()

    @staticmethod
    def _release_files(session: Session):
        session.link.closed = True
        with session.cond:
            for up in session.uploads:
                up.file.close()
            session.uploads.clear()
        for down in session.downloads.values():
            down.file.close()
        session.downloads.clear()

    def _recover(self, cid: str) -> list:
        """Interrupted transfers go back to waiting, so they continue after reconnecting."""
        changed = []
        for msg in self.history.chat(cid).values():
            if msg["kind"] == "file" and msg["status"] in ("sending", "receiving"):
                msg["status"] = "queued" if msg["out"] else "waiting"
                changed.append(msg)
        if changed:
            self.history.put(cid, *changed)
        return changed

    # ------------------------------------------------------------ sending
    def send_text(self, cid: str, text: str) -> dict:
        text = text.strip()
        if not text:
            raise ValueError("The message is empty")
        if len(text) > MAX_TEXT:
            raise ValueError(f"The message is too long (limit {MAX_TEXT:,} characters)")
        return self._add_outgoing(cid, {"kind": "text", "text": text})

    def send_file(self, cid: str, path) -> dict:
        path = Path(path)
        if not path.is_file():
            raise ValueError(f"{path.name or path} is not a file")
        with open(path, "rb"):
            pass            # fail now, not after the friend accepts
        return self._add_outgoing(cid, {
            "kind": "file", "name": clean_filename(path.name), "path": str(path.resolve()),
            "size": path.stat().st_size, "done": 0})

    def _add_outgoing(self, cid: str, body: dict) -> dict:
        with self.lock:
            if cid not in self.profile.contacts:
                raise ValueError("This contact no longer exists")
            msg = {"id": new_id(), "out": True, "ts": time.time(), "status": "queued",
                   "seen": True, **body}
            self.history.put(cid, msg)
            session = self.sessions.get(cid)
            if session:
                self._transmit(session, msg)
            self._last_typing.pop(cid, None)
        self._emit("message", cid=cid, msg=msg)
        return msg

    def typing(self, cid: str):
        """Call on every keystroke; it is sent at most every 3 seconds."""
        now = time.time()
        session = self.sessions.get(cid)
        if session and now - self._last_typing.get(cid, 0) > 3:
            self._last_typing[cid] = now
            session.post(t="typing")

    def mark_read(self, cid: str):
        with self.lock:
            msgs = [m for m in self.history.chat(cid).values() if not m["out"] and not m["seen"]]
            if not msgs:
                return
            for m in msgs:
                m["seen"] = True
            self.history.put(cid, *msgs)
            session = self.sessions.get(cid)
            if session:
                self._send_read(session, msgs)
        self._emit("contacts")

    def _send_read(self, session: Session, msgs: list):
        for i in range(0, len(msgs), 500):
            session.post(t="read", ids=[m["id"] for m in msgs[i:i + 500]])
        for m in msgs:
            m["told"] = True
        if msgs:
            self.history.put(session.cid, *msgs)

    # ------------------------------------------------------------ files
    def accept_file(self, cid: str, mid: str):
        with self.lock:
            msg = self.history.chat(cid).get(mid)
            if not msg or msg["out"] or msg["status"] != "offered":
                return
            session = self.sessions.get(cid)
            msg["status"] = "waiting"       # also survives being offline right now
            self.history.put(cid, msg)
            if session:
                self._begin_download(session, msg)
        self._emit("update", cid=cid, msg=msg)

    def _begin_download(self, session: Session, msg: dict):
        try:
            folder = Path(self.profile.settings["downloads"])
            folder.mkdir(parents=True, exist_ok=True)
            down = _Download(msg, folder / f".{msg['id']}.part")
        except OSError as e:
            session.post(t="cancel", id=msg["id"])
            self._file_state(session.cid, msg, "failed")
            self._emit("error", text=f"Cannot save the file: {e.strerror or e}")
            return
        session.downloads[msg["id"]] = down
        msg["done"] = down.pos
        self._file_state(session.cid, msg, "receiving")
        session.post(t="accept", id=msg["id"], start=down.pos)

    def cancel_file(self, cid: str, mid: str):
        """Declines, stops or withdraws a file, whichever applies."""
        with self.lock:
            msg = self.history.chat(cid).get(mid)
            if not msg or msg["kind"] != "file" or msg["status"] not in (
                    "queued", "offered", "waiting", "sending", "receiving"):
                return
            session = self.sessions.get(cid)
            self._file_state(cid, msg, "cancelled")
            if session:
                session.post(t="cancel", id=mid)
        self._stop_transfer(session, mid)

    def _stop_transfer(self, session, mid: str):
        if session:
            session.drop_upload(mid)
            down = session.downloads.pop(mid, None)
            if down:
                down.file.close()
                down.part.unlink(missing_ok=True)

    def _file_state(self, cid: str, msg: dict, status: str):
        with self.lock:
            msg["status"] = status
            if cid in self.profile.contacts:
                self.history.put(cid, msg)
        self._emit("update", cid=cid, msg=msg)

    def _progress(self, cid: str, msg: dict, done: int):
        msg["done"] = done
        now = time.time()
        if now - self._last_progress.get(msg["id"], 0) > 0.1:
            self._last_progress[msg["id"]] = now
            self._emit("update", cid=cid, msg=msg)

    def _on_data(self, session: Session, mid: str, block: bytes):
        down = session.downloads.get(mid)
        if not down:
            return          # cancelled while this piece was on its way
        try:
            if down.pos + len(block) > down.msg["size"]:
                raise ValueError("More data than announced")
            down.file.write(block)
        except (OSError, ValueError) as e:
            if session.link.closed or down.file.closed:
                return      # replaced by a newer connection, or cancelled just now
            session.post(t="cancel", id=mid)
            self._stop_transfer(session, mid)
            self._file_state(session.cid, down.msg, "failed")
            self._emit("error", text=f"Receiving {down.msg['name']} failed: {e}")
            return
        down.sha.update(block)
        down.pos += len(block)
        self._progress(session.cid, down.msg, down.pos)

    def _finish_download(self, session: Session, mid: str, sha: str):
        down = session.downloads.pop(mid, None)
        if not down:
            return
        msg = down.msg
        try:
            down.file.close()
            if down.pos != msg["size"] or down.sha.hexdigest() != sha:
                down.part.unlink(missing_ok=True)
                raise ValueError("the file changed while it was being sent")
            target = self._free_name(down.part.parent, msg["name"])
            os.replace(down.part, target)
        except (OSError, ValueError) as e:
            session.post(t="cancel", id=mid)
            self._file_state(session.cid, msg, "failed")
            self._emit("error", text=f"Receiving {msg['name']} failed: {e}")
            return
        msg["path"], msg["done"] = str(target), msg["size"]
        self._file_state(session.cid, msg, "done")
        session.post(t="done", id=mid)

    @staticmethod
    def _free_name(folder: Path, name: str) -> Path:
        target, n = folder / name, 1
        while target.exists():
            target = folder / f"{Path(name).stem} ({n}){Path(name).suffix}"
            n += 1
        return target

    # ------------------------------------------------------------ receiving
    def _on_message(self, session: Session, data: dict):
        cid, kind, mid = session.cid, data["t"], data.get("id", "")
        if self.sessions.get(cid) is not session and kind not in ("msg", "ack", "read"):
            # A newer connection took over. A late file message from this one must not claim
            # the transfer, or the new connection would wait for it forever.
            return
        if kind == "ping":
            return
        if kind == "typing":
            return self._emit("typing", cid=cid, on=True)
        if kind == "name":
            return self._edit_contact(cid, name=clean_name(data["name"]))
        if kind == "read":
            with self.lock:
                chat = self.history.chat(cid)
                msgs = [m for i in data["ids"] if (m := chat.get(i)) and m["out"]
                        and m["kind"] == "text" and m["status"] != "read"]
                for m in msgs:
                    m["status"] = "read"
                self.history.put(cid, *msgs)
            for m in msgs:
                self._emit("update", cid=cid, msg=m)
            return
        if not isinstance(mid, str) or not _MSG_ID.fullmatch(mid):
            raise ValueError("Bad message id")
        with self.lock:
            msg = self.history.chat(cid).get(mid)
        if kind in ("msg", "file"):
            return self._on_new(session, kind, mid, data, msg)
        if not msg:
            return
        if kind == "ack" and msg["out"]:
            with self.lock:
                if msg["status"] != "queued":
                    return
                msg["status"] = "delivered" if msg["kind"] == "text" else "offered"
                self.history.put(cid, msg)
            self._emit("update", cid=cid, msg=msg)
        elif msg["kind"] != "file":
            return
        elif kind == "accept" and msg["out"] and msg["status"] in ("queued", "offered"):
            self._begin_upload(session, msg, int(data["start"]))
        elif kind == "end" and not msg["out"]:
            self._finish_download(session, mid, data["sha"])
        elif kind == "done" and msg["out"] and msg["status"] in ("queued", "offered", "sending"):
            msg["done"] = msg["size"]
            self._file_state(cid, msg, "done")
        elif kind == "cancel" and msg["status"] not in ("done", "failed", "cancelled"):
            self._stop_transfer(session, mid)
            self._file_state(cid, msg, "cancelled")

    def _begin_upload(self, session: Session, msg: dict, start: int):
        try:
            if os.path.getsize(msg["path"]) != msg["size"]:
                raise OSError("the file has changed")
            up = _Upload(msg, start)
        except OSError as e:
            session.post(t="cancel", id=msg["id"])
            self._file_state(session.cid, msg, "failed")
            self._emit("error", text=f"Cannot send {msg['name']}: {e.strerror or e}")
            return
        self._file_state(session.cid, msg, "sending")
        session.upload(up)

    def _on_new(self, session: Session, kind: str, mid: str, data: dict, known):
        cid = session.cid
        if known:       # sent again after a reconnect
            if known["out"]:
                return
            if known["kind"] == "file":
                with self.lock:
                    if known["status"] == "waiting" and mid not in session.downloads:
                        self._begin_download(session, known)
                    elif known["status"] == "cancelled":
                        session.post(t="cancel", id=mid)
                    elif known["status"] == "done":
                        session.post(t="done", id=mid)
                    else:
                        session.post(t="ack", id=mid)
            else:
                session.post(t="ack", id=mid)
            return
        msg = {"id": mid, "out": False, "ts": min(float(data["ts"]), time.time()),
               "seen": False}
        if kind == "msg":
            msg |= {"kind": "text", "text": clean_text(str(data["text"])[:MAX_TEXT]),
                    "status": "received"}
        else:
            size = data["size"]
            if not isinstance(size, int) or size < 0:
                raise ValueError("Bad file size")
            msg |= {"kind": "file", "name": clean_filename(data["name"]), "size": size,
                    "done": 0, "path": "", "status": "offered"}
        with self.lock:
            if cid not in self.profile.contacts:
                return
            self.history.put(cid, msg)
        session.post(t="ack", id=mid)
        self._emit("typing", cid=cid, on=False)
        self._emit("message", cid=cid, msg=msg)

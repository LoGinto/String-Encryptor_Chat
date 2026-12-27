"""Encrypted storage: the profile (keys, contacts, settings) and message history."""
import base64
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
from pathlib import Path

from cryptography.exceptions import InvalidTag

from .crypto import Identity, hmac256, scrypt_key, seal, unseal


class WrongPassword(Exception):
    pass


class ProfileBusy(Exception):
    pass


def default_dir() -> Path:
    if os.environ.get("SEC_CHAT_HOME"):
        return Path(os.environ["SEC_CHAT_HOME"])
    if sys.platform == "win32":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData/Roaming"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share"))
    return base / "StringEncryptorChat"


def clean_name(name: str, fallback: str = "Friend") -> str:
    """Names come from other people: keep them short, on one line, and printable."""
    name = " ".join("".join(c if c.isprintable() else " " for c in str(name)).split())
    return name[:40].strip() or fallback


def clean_text(text: str) -> str:
    """Drop control characters, which could otherwise drive a terminal."""
    return "".join(c for c in text if c in "\n\t" or c.isprintable() or c in "\u200d\u200c")


_RESERVED = re.compile(r"^(con|prn|aux|nul|com\d|lpt\d)(\.|$)", re.I)


def clean_filename(name: str) -> str:
    """A bare file name that is safe on both Windows and Linux."""
    name = str(name).replace("\\", "/").split("/")[-1]
    name = "".join("_" if c in '<>:"|?*' or not c.isprintable() else c for c in name)
    name = name.strip(" .") or "file"
    if _RESERVED.match(name):
        name = "_" + name
    stem, dot, ext = name.rpartition(".")
    if dot and len(ext) <= 12:
        while len(name.encode()) > 180 and stem:
            stem = stem[:-1]
            name = f"{stem}.{ext}"
    while len(name.encode()) > 180:
        name = name[:-1]
    return name


def write_atomic(path: Path, data: bytes):
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


class Profile:
    """Your identity, contacts and settings, encrypted with a master key.

    With a profile password the master key itself is locked by scrypt. Without
    one it is only protected by the file permissions of your user account.
    """

    def __init__(self, folder: Path, master: bytes, lock_file):
        self.folder, self.master, self._lock_file = folder, master, lock_file
        self.data = {}
        self.identity: Identity | None = None

    # ---- opening ----
    @staticmethod
    def exists(folder: Path) -> bool:
        return (folder / "profile.json").exists()

    @staticmethod
    def has_password(folder: Path) -> bool:
        return "salt" in json.loads((folder / "profile.json").read_text())

    @classmethod
    def create(cls, folder: Path, name: str, password: str = "", history: bool = False):
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        lock = cls._lock(folder)
        if cls.exists(folder):
            lock.close()
            raise FileExistsError("A profile already exists here")
        self = cls(folder, secrets.token_bytes(32), lock)
        self.identity = Identity()
        self.data = {
            "seed": base64.b64encode(self.identity.seed).decode(),
            "name": clean_name(name, "Me"),
            "settings": {"history": history, "port": 5555, "external_host": "",
                         "downloads": str(Path.home() / "Downloads")},
            "contacts": {}, "invites": [],
        }
        self.save()
        self.set_password(password)     # writes profile.json last: it marks completion
        return self

    @classmethod
    def open(cls, folder: Path, password: str = ""):
        info = json.loads((folder / "profile.json").read_text())
        key = base64.b64decode(info["key"])
        if "salt" in info:
            try:
                key = unseal(scrypt_key(password, base64.b64decode(info["salt"])), key, b"master")
            except InvalidTag:
                raise WrongPassword("Wrong password") from None
        lock = cls._lock(folder)
        try:
            self = cls(folder, key, lock)
            self.data = json.loads(unseal(key, (folder / "vault.bin").read_bytes(), b"vault"))
            self.identity = Identity(base64.b64decode(self.data["seed"]))
            return self
        except BaseException:
            lock.close()
            raise

    @staticmethod
    def _lock(folder: Path):
        """Two copies of the app on one profile would overwrite each other's data."""
        f = open(folder / "lock", "a+")
        try:
            if sys.platform == "win32":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            f.close()
            raise ProfileBusy("The chat is already running with this profile") from None
        return f

    def close(self):
        self._lock_file.close()

    # ---- saving ----
    def set_password(self, password: str):
        info = {"version": 2, "key": base64.b64encode(self.master).decode()}
        if password:
            salt = secrets.token_bytes(16)
            info["salt"] = base64.b64encode(salt).decode()
            info["key"] = base64.b64encode(
                seal(scrypt_key(password, salt), self.master, b"master")).decode()
        write_atomic(self.folder / "profile.json", json.dumps(info).encode())

    def save(self):
        write_atomic(self.folder / "vault.bin",
                     seal(self.master, json.dumps(self.data).encode(), b"vault"))

    @property
    def settings(self) -> dict:
        return self.data["settings"]

    @property
    def contacts(self) -> dict:
        return self.data["contacts"]


class History:
    """Messages per contact. Always kept in memory, and on disk only when enabled."""

    def __init__(self, profile: Profile, on_disk: bool):
        self._key = hmac256(profile.master, b"history")
        self._path = profile.folder / "history.db"
        self._lock = threading.RLock()
        self._chats: dict = {}
        self._db = None
        if on_disk:
            self._open()

    def _open(self):
        self._db = sqlite3.connect(self._path, check_same_thread=False)
        if os.name != "nt":
            os.chmod(self._path, 0o600)
        self._db.execute("PRAGMA secure_delete=ON")
        self._db.execute("CREATE TABLE IF NOT EXISTS messages (n INTEGER PRIMARY KEY, "
                         "chat BLOB, id TEXT, body BLOB, UNIQUE(chat, id))")
        self._db.commit()

    def _tag(self, cid: str) -> bytes:
        return hmac256(self._key, cid.encode())[:16]

    def _write(self, cid: str, msg: dict):
        tag = self._tag(cid)
        body = seal(self._key, json.dumps(msg).encode(), tag + msg["id"].encode())
        self._db.execute(
            "INSERT INTO messages (chat, id, body) VALUES (?, ?, ?) "
            "ON CONFLICT(chat, id) DO UPDATE SET body = excluded.body", (tag, msg["id"], body))

    def chat(self, cid: str) -> dict:
        """Ordered {message id: message}. Treat it as read-only; use put() to change."""
        with self._lock:
            if cid not in self._chats:
                chat = {}
                if self._db:
                    tag = self._tag(cid)
                    for mid, body in self._db.execute(
                            "SELECT id, body FROM messages WHERE chat = ? ORDER BY n", (tag,)):
                        try:
                            chat[mid] = json.loads(unseal(self._key, body, tag + mid.encode()))
                        except (InvalidTag, ValueError):
                            continue     # one damaged row must not hide the rest
                self._chats[cid] = chat
            return self._chats[cid]

    def put(self, cid: str, *msgs: dict):
        with self._lock:
            chat = self.chat(cid)
            for msg in msgs:
                chat[msg["id"]] = msg
                if self._db:
                    self._write(cid, msg)
            if self._db:
                self._db.commit()

    def forget(self, cid: str):
        with self._lock:
            self._chats[cid] = {}
            if self._db:
                self._db.execute("DELETE FROM messages WHERE chat = ?", (self._tag(cid),))
                self._db.commit()

    def enable(self, on: bool):
        """Turning it on saves what is in memory; turning it off erases the file."""
        with self._lock:
            if on and not self._db:
                self._open()
                for cid, chat in self._chats.items():
                    for msg in chat.values():
                        self._write(cid, msg)
                self._db.commit()
            elif not on and self._db:
                self._db.execute("DELETE FROM messages")
                self._db.commit()
                self.close()
                self._path.unlink(missing_ok=True)

    def close(self):
        with self._lock:
            if self._db:
                self._db.close()
                self._db = None

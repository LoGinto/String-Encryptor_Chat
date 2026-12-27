import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import engine as engine_module            # noqa: E402
from core.engine import Engine                      # noqa: E402
from core.store import Profile                      # noqa: E402


def wait_for(check, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        value = check()
        if value:
            return value
        time.sleep(0.01)
    raise AssertionError("Timed out waiting")


class Person:
    """An engine with its own profile folder that can be restarted."""

    def __init__(self, folder, name, history=True):
        self.folder, self.events = folder, []
        self.profile = Profile.create(folder / "profile", name, history=history)
        self.profile.settings["port"] = 0
        self.profile.settings["downloads"] = str(folder / "downloads")
        self.profile.save()
        self.run()

    def run(self):
        self.engine = Engine(self.profile, lambda k, d: self.events.append((k, d)),
                             discover=False)
        # Keep the same port over restarts, like a real installation.
        self.engine.start()
        self.profile.settings["port"] = self.engine.port

    def restart(self):
        self.profile = Profile.open(self.folder / "profile")
        self.run()

    def texts(self, cid):
        return [m["text"] for m in self.engine.messages(cid) if m["kind"] == "text"]


@pytest.fixture
def pair(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_module, "local_addresses", lambda: ["127.0.0.1"])
    a, b = Person(tmp_path / "a", "Alice"), Person(tmp_path / "b", "Bob")
    a.cid = b.engine.accept_invite(a.engine.create_invite())      # b's name for a
    b.cid = wait_for(lambda: next(iter(a.engine.contacts()), None))["id"]
    wait_for(lambda: a.engine.online(b.cid) and b.engine.online(a.cid))
    yield a, b
    for p in (a, b):
        p.engine.stop()

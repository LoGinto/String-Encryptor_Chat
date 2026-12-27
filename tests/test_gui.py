"""Two real windows talk to each other without a screen."""
import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

import gui                                          # noqa: E402
from core import engine as engine_module            # noqa: E402
from core.store import Profile                      # noqa: E402
from ui.dialogs import ConnectDialog                # noqa: E402


def test_two_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_module, "local_addresses", lambda: ["127.0.0.1"])
    app = gui.make_app()

    def until(check):
        end = time.time() + 15
        while not check():
            assert time.time() < end, "Timed out waiting"
            app.processEvents()
            time.sleep(0.005)

    def window(name):
        profile = Profile.create(tmp_path / name, name)
        profile.settings.update(port=0, downloads=str(tmp_path / name / "dl"))
        w = gui.MainWindow(profile)
        w.show()
        return w

    a, b = window("Ann"), window("Ben")
    invite = a.connect_dialog = ConnectDialog(a, a.engine)
    paste = ConnectDialog(b, b.engine, invite.code.toPlainText())
    paste.connect_now()
    until(lambda: invite.contact and paste.contact)
    a.connect_dialog = None
    a.open_chat(invite.contact)
    b.open_chat(paste.contact)

    a.chat.edit.setPlainText("<b>hi</b> " + "x" * 500)
    a.chat.send()
    assert a.chat.edit.toPlainText() == ""
    until(lambda: b.chat.bubbles)
    bubble = next(iter(b.chat.bubbles.values()))
    assert bubble.text.toPlainText().startswith("<b>hi</b> xxx")
    assert bubble.text.width() < b.chat.width()

    (tmp_path / "f.txt").write_text("data")
    a.chat.send_files([str(tmp_path / "f.txt")])
    until(lambda: len(b.chat.bubbles) == 2)
    list(b.chat.bubbles.values())[1].accept.click()
    until(lambda: (tmp_path / "Ben/dl/f.txt").exists())

    a.show_page(1)
    a.sealed.plain.setPlainText("secret")
    a.sealed.encrypt()
    b.sealed.incoming.setPlainText(a.sealed.sealed.toPlainText())
    b.sealed.decrypt()
    assert b.sealed.opened.toPlainText() == "secret"
    assert b.sealed.signed.text() == "Signed by Ann"
    a.show_page(2)

    b.close()
    until(lambda: not a.engine.online(invite.contact))
    a.engine.remove_contact(invite.contact)
    a.close_chat()
    until(lambda: a.model.rowCount() == 0)
    a.close()

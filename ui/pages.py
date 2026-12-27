"""Sealed messages and settings."""
from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QComboBox, QFileDialog, QHBoxLayout,
                               QLineEdit, QPlainTextEdit, QScrollArea, QStackedWidget, QVBoxLayout,
                               QWidget)

from core.crypto import (b64d, b64e, decode_key, encode_key, generate_password,
                         password_strength)
from core.sealed import needs_password, open_sealed, seal_for, seal_password

from .dialogs import PasswordPair, ask
from .widgets import button, copy, label

WITH_PASSWORD, WITH_KEY = "password", "key"


class Page(QWidget):
    toast = Signal(str)

    def __init__(self, title, subtitle):
        super().__init__(objectName="page")
        self.setAttribute(Qt.WA_StyledBackground)
        outer = QHBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea(widgetResizable=True)
        outer.addWidget(scroll)
        body = QWidget(objectName="page")
        scroll.setWidget(body)
        center = QHBoxLayout(body)
        center.setContentsMargins(30, 28, 30, 28)
        column = QWidget()
        column.setMaximumWidth(720)
        center.addStretch(1)
        center.addWidget(column, 20)
        center.addStretch(1)
        self.box = QVBoxLayout(column)
        self.box.setContentsMargins(0, 0, 0, 0)
        self.box.setSpacing(12)
        self.box.addWidget(label(title, "h1"))
        self.box.addWidget(label(subtitle, "muted", wrap=True))

    def card(self, title, text=""):
        card = QWidget(objectName="card")
        card.setAttribute(Qt.WA_StyledBackground)
        box = QVBoxLayout(card)
        box.setContentsMargins(20, 16, 20, 18)
        box.setSpacing(10)
        box.addWidget(label(title, "h2"))
        if text:
            box.addWidget(label(text, "small", wrap=True))
        self.box.addWidget(card)
        return box


def row(*widgets, stretch_first=False):
    box = QHBoxLayout()
    for i, w in enumerate(widgets):
        box.addWidget(w, 1 if stretch_first and i == 0 else 0)
    if not stretch_first:
        box.addStretch()
    return box


class SealedPage(Page):
    def __init__(self, engine):
        super().__init__("Sealed messages", "Encrypt a text and send it through anything you like: "
                         "e-mail, Discord, a USB stick. Only the right person can open it.")
        self.engine = engine
        tabs, self.stack = QButtonGroup(self), QStackedWidget()
        buttons = []
        for i, text in enumerate(("Encrypt", "Decrypt")):
            b = button(text, name="tab")
            b.setCheckable(True)
            tabs.addButton(b, i)
            buttons.append(b)
        buttons[0].setChecked(True)
        tabs.idClicked.connect(self.stack.setCurrentIndex)
        self.box.addLayout(row(*buttons))
        self.box.addWidget(self.stack, 1)
        self.stack.addWidget(self._encrypt())
        self.stack.addWidget(self._decrypt())

    def _encrypt(self):
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(10)
        self.target = QComboBox()
        self.target.setAccessibleName("Who can open it")
        self.target.currentIndexChanged.connect(self._target_changed)
        box.addWidget(self.target)
        self.key = QLineEdit(placeholderText="Your friend's public key, SEK2-…")
        box.addWidget(self.key)
        self.password_row = QWidget()
        prow = QHBoxLayout(self.password_row)
        prow.setContentsMargins(0, 0, 0, 0)
        self.password = QLineEdit(placeholderText="Password")
        self.strength = label("", "small")
        self.password.textChanged.connect(lambda t: self.strength.setText(password_strength(t)[1]))
        prow.addWidget(self.password, 1)
        prow.addWidget(self.strength)
        prow.addWidget(button("Generate", lambda: self.password.setText(generate_password())))
        prow.addWidget(button("Copy", lambda: self._copy(self.password.text())))
        box.addWidget(self.password_row)
        self.plain = QPlainTextEdit(placeholderText="Your message")
        self.plain.setMinimumHeight(130)
        box.addWidget(self.plain, 1)
        box.addLayout(row(button("Encrypt", self.encrypt, "primary")))
        self.sealed = QPlainTextEdit(readOnly=True, placeholderText="The sealed message appears here")
        self.sealed.setMinimumHeight(130)
        box.addWidget(self.sealed, 1)
        box.addLayout(row(button("Copy", lambda: self._copy(self.sealed.toPlainText())),
                          button("Save to file", self._save)))
        return page

    def _decrypt(self):
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(10)
        self.incoming = QPlainTextEdit(placeholderText="Paste the sealed message here")
        self.incoming.setMinimumHeight(150)
        self.incoming.textChanged.connect(self._incoming_changed)
        box.addWidget(self.incoming, 1)
        self.open_password = QLineEdit(placeholderText="Password")
        self.open_password.setEchoMode(QLineEdit.Password)
        self.open_password.returnPressed.connect(self.decrypt)
        self.open_password.hide()
        box.addWidget(self.open_password)
        box.addLayout(row(button("Decrypt", self.decrypt, "primary"),
                          button("Open file", self._load)))
        self.signed = label("", "ok", wrap=True, select=True)
        box.addWidget(self.signed)
        self.opened = QPlainTextEdit(readOnly=True, placeholderText="The message appears here")
        self.opened.setMinimumHeight(150)
        box.addWidget(self.opened, 1)
        box.addLayout(row(button("Copy", lambda: self._copy(self.opened.toPlainText()))))
        return page

    def refresh(self):
        """Contacts may have changed since the page was last visible."""
        current = self.target.currentData()
        self.target.blockSignals(True)
        self.target.clear()
        for c in self.engine.contacts():
            self.target.addItem(f"For {c['name']}", c["id"])
        self.target.addItem("For anyone with the password", WITH_PASSWORD)
        self.target.addItem("For a public key", WITH_KEY)
        self.target.setCurrentIndex(max(self.target.findData(current), 0))
        self.target.blockSignals(False)
        self._target_changed()

    def _target_changed(self):
        self.key.setVisible(self.target.currentData() == WITH_KEY)
        self.password_row.setVisible(self.target.currentData() == WITH_PASSWORD)

    def encrypt(self):
        target, text = self.target.currentData(), self.plain.toPlainText()
        try:
            if not text:
                raise ValueError("Write a message first")
            if target == WITH_PASSWORD:
                result = seal_password(self.password.text(), text)
            else:
                public = decode_key(self.key.text()) if target == WITH_KEY else b64d(target)
                result = seal_for(self.engine.me, public, text)
            self.sealed.setPlainText(result)
        except ValueError as e:
            self.toast.emit(str(e))

    def _incoming_changed(self):
        try:
            self.open_password.setVisible(needs_password(self.incoming.toPlainText()))
        except ValueError:
            self.open_password.hide()

    def decrypt(self):
        self.opened.clear()
        self.signed.clear()
        try:
            result = open_sealed(self.engine.me, self.incoming.toPlainText(),
                                 self.open_password.text())
        except ValueError as e:
            self.toast.emit(str(e))
            return
        self.opened.setPlainText(result.text)
        if result.sender is None:
            text = "Opened. A password does not prove who wrote it"
        elif result.sender == self.engine.me.public:
            text = "Signed by you"
        elif b64e(result.sender) in self.engine.profile.contacts:
            text = f"Signed by {self.engine.name_of(b64e(result.sender))}"
        else:
            text = f"Signed by someone who is not in your contacts: {encode_key(result.sender)}"
        self.signed.setText(text)

    def _copy(self, text):
        if text:
            copy(text)
            self.toast.emit("Copied")

    def _save(self):
        if not self.sealed.toPlainText():
            return self.toast.emit("Encrypt a message first")
        path, _ = QFileDialog.getSaveFileName(self, "Save", str(Path.home() / "message.sealed.txt"))
        if path:
            try:
                Path(path).write_text(self.sealed.toPlainText(), encoding="utf-8")
                self.toast.emit("Saved")
            except OSError as e:
                self.toast.emit(f"Could not save: {e.strerror}")

    def _load(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open", str(Path.home()))
        if path:
            try:
                if Path(path).stat().st_size > 20_000_000:
                    raise ValueError("This file is too big to be a sealed message")
                self.incoming.setPlainText(Path(path).read_text(encoding="utf-8"))
            except UnicodeDecodeError:
                self.toast.emit("This file is not a sealed message")
            except (OSError, ValueError) as e:
                self.toast.emit(str(e))


class SettingsPage(Page):
    renamed = Signal()

    def __init__(self, engine):
        super().__init__("Settings", f"Listening on port {engine.port}")
        self.engine = engine
        settings = engine.profile.settings

        box = self.card("Your name")
        self.name = QLineEdit(engine.name, maxLength=40)
        self.name.returnPressed.connect(self._save_name)
        box.addLayout(row(self.name, button("Save", self._save_name), stretch_first=True))

        box = self.card("Your public key", "Safe to share. Friends can use it to write you sealed "
                        "messages without connecting first.")
        key = QLineEdit(encode_key(engine.me.public), readOnly=True)
        key.setCursorPosition(0)
        box.addLayout(row(key, button("Copy", lambda: (copy(key.text()), self.toast.emit("Copied"))),
                          stretch_first=True))

        box = self.card("Message history", "Saved messages are encrypted. Without history, "
                        "they disappear when you close the app, including ones not delivered yet.")
        self.history = QCheckBox("Keep message history on this PC", checked=settings["history"])
        self.history.clicked.connect(self._toggle_history)
        box.addWidget(self.history)

        box = self.card("Received files")
        self.downloads = QLineEdit(settings["downloads"], readOnly=True)
        box.addLayout(row(self.downloads, button("Change", self._choose_folder), stretch_first=True))

        box = self.card("Friends outside your network",
                        "At home, or with Tailscale on both PCs, leave this empty. Otherwise forward "
                        f"TCP port {engine.port} in your router and enter your public IP address or "
                        "domain. It is added to new invite codes.")
        self.external = QLineEdit(settings["external_host"], placeholderText="203.0.113.7 or home.example.com")
        self.external.returnPressed.connect(self._save_external)
        box.addLayout(row(self.external, button("Save", self._save_external), stretch_first=True))

        box = self.card("Profile password", "Protects your keys and messages on this PC. "
                        "Leave it empty to remove the password. It cannot be recovered.")
        self.password = PasswordPair()
        box.addWidget(self.password)
        box.addLayout(row(button("Change password", self._save_password)))
        self.box.addStretch()

    def _save_name(self):
        self.engine.set_name(self.name.text())
        self.name.setText(self.engine.name)
        self.renamed.emit()
        self.toast.emit("Saved")

    def _toggle_history(self, on):
        if not on and not ask(self, "Turn off history?", "All saved messages are erased from this "
                              "PC now. This cannot be undone.", "Erase and turn off", danger=True):
            self.history.setChecked(True)
            return
        self.engine.set_setting("history", on)

    def _choose_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Save received files in", self.downloads.text())
        if path:
            self.engine.set_setting("downloads", path)
            self.downloads.setText(path)

    def _save_external(self):
        host = self.external.text().strip()
        if any(c in host for c in ", /") or host.count(":") == 1:
            return self.toast.emit("Enter only the address, without a port or http://")
        self.engine.set_setting("external_host", host)
        self.toast.emit("Saved. Create a new invite code to use it")

    def _save_password(self):
        try:
            password = self.password.value()
        except ValueError as e:
            return self.toast.emit(str(e))
        if not password and not ask(self, "Remove the password?", "Anyone using your account on this "
                                    "PC could then open your messages.", "Remove password", danger=True):
            return
        self.engine.profile.set_password(password)
        self.password.first.clear()
        self.password.second.clear()
        self.toast.emit("Password changed" if password else "Password removed")

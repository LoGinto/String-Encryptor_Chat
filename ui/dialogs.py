"""First start, unlocking, connecting with a friend, and safety codes."""
import threading

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QDialog, QGridLayout, QHBoxLayout,
                               QLineEdit, QPlainTextEdit, QStackedWidget, QVBoxLayout, QWidget)

from core import APP_NAME
from core.crypto import INVITE_PREFIX, password_strength
from core.store import Profile, ProfileBusy, WrongPassword

from .widgets import button, copy, label, password_edit


class Dialog(QDialog):
    def __init__(self, parent, title, width=460):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(width)
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(28, 26, 28, 24)
        self.box.setSpacing(12)

    def buttons(self, *items):
        row = QHBoxLayout()
        row.addStretch()
        for b in items:
            row.addWidget(b)
        self.box.addSpacing(6)
        self.box.addLayout(row)


def ask(parent, title, text, yes, danger=False) -> bool:
    d = Dialog(parent, title, 400)
    d.box.addWidget(label(title, "h2"))
    d.box.addWidget(label(text, "muted", wrap=True))
    cancel = button("Cancel", d.reject)
    d.buttons(cancel, button(yes, d.accept, "danger" if danger else "primary"))
    cancel.setFocus()
    return d.exec() == QDialog.Accepted


def ask_text(parent, title, text, value="") -> str | None:
    d = Dialog(parent, title, 400)
    d.box.addWidget(label(title, "h2"))
    d.box.addWidget(label(text, "muted", wrap=True))
    edit = QLineEdit(value)
    edit.selectAll()
    d.box.addWidget(edit)
    ok = button("Save", d.accept, "primary")
    ok.setDefault(True)
    d.buttons(button("Cancel", d.reject), ok)
    return edit.text() if d.exec() == QDialog.Accepted else None


class PasswordPair(QWidget):
    """Password, repeat, and a strength hint."""

    def __init__(self):
        super().__init__()
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        self.first = password_edit("Password (optional)")
        self.second = password_edit("Repeat password")
        self.hint = label("", "small")
        for w in (self.first, self.second, self.hint):
            box.addWidget(w)
        self.first.textChanged.connect(
            lambda t: self.hint.setText(t and f"Strength: {password_strength(t)[1]}"))

    def value(self) -> str:
        if self.first.text() != self.second.text():
            raise ValueError("The two passwords are different")
        return self.first.text()


class SetupDialog(Dialog):
    def __init__(self, folder):
        super().__init__(None, APP_NAME, 440)
        self.folder, self.profile = folder, None
        self.box.addWidget(label("Welcome", "h1"))
        self.box.addWidget(label("Private messages straight from your PC to a friend's. "
                                 "No account, no server in between.", "muted", wrap=True))
        self.box.addSpacing(8)
        self.name = QLineEdit(placeholderText="Your name, as friends will see it", maxLength=40)
        self.box.addWidget(self.name)
        self.password = PasswordPair()
        self.box.addWidget(self.password)
        self.box.addWidget(label("The password protects your keys and messages if someone else uses "
                                 "this PC. It cannot be recovered.", "small", wrap=True))
        self.history = QCheckBox("Keep encrypted message history on this PC")
        self.box.addWidget(self.history)
        self.error = label("", "error", wrap=True)
        self.box.addWidget(self.error)
        start = button("Start chatting", self.create, "primary")
        start.setDefault(True)
        self.buttons(start)

    def create(self):
        try:
            if not self.name.text().strip():
                raise ValueError("Enter your name first")
            self.profile = Profile.create(self.folder, self.name.text(), self.password.value(),
                                          self.history.isChecked())
            self.accept()
        except (ValueError, OSError, ProfileBusy) as e:
            self.error.setText(str(e))


class UnlockDialog(Dialog):
    def __init__(self, folder):
        super().__init__(None, APP_NAME, 380)
        self.folder, self.profile = folder, None
        self.box.addWidget(label("Welcome back", "h1"))
        self.password = password_edit("Profile password")
        self.box.addWidget(self.password)
        self.error = label("", "error", wrap=True)
        self.box.addWidget(self.error)
        unlock = button("Unlock", self.unlock, "primary")
        unlock.setDefault(True)
        self.buttons(unlock)

    def unlock(self):
        try:
            self.profile = Profile.open(self.folder, self.password.text())
            self.accept()
        except (WrongPassword, ProfileBusy, OSError, ValueError) as e:
            self.error.setText(str(e))
            self.password.selectAll()


class ConnectDialog(Dialog):
    """One friend makes a code, the other pastes it. That is all."""
    finished_connecting = Signal(str, str)      # contact id, error

    def __init__(self, parent, engine, clipboard_text=""):
        super().__init__(parent, "New chat", 500)
        self.engine, self.contact = engine, None
        self.box.addWidget(label("New chat", "h1"))
        tabs, group = QHBoxLayout(), QButtonGroup(self)
        self.stack = QStackedWidget()
        for i, (text, page) in enumerate((("Invite a friend", self.invite_page()),
                                          ("I have a code", self.code_page()))):
            tab = button(text, name="tab")
            tab.setCheckable(True)
            tab.setAutoDefault(False)
            group.addButton(tab, i)
            tabs.addWidget(tab)
            self.stack.addWidget(page)
        tabs.addStretch()
        group.idClicked.connect(self.show_page)
        self.tabs = group
        self.box.addLayout(tabs)
        self.box.addWidget(self.stack)
        self.finished_connecting.connect(self.on_finished)
        has_code = clipboard_text.strip().startswith(INVITE_PREFIX) and \
            clipboard_text.strip() != self.last_own_code(parent)
        if has_code:
            self.input.setPlainText(clipboard_text.strip())
        group.button(int(has_code)).setChecked(True)
        self.show_page(int(has_code))

    @staticmethod
    def last_own_code(parent):
        return getattr(parent, "own_code", None)

    def invite_page(self):
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 6, 0, 0)
        box.addWidget(label("Send this code to your friend. They paste it into their app and "
                            "you are connected.", "muted", wrap=True))
        self.code = QPlainTextEdit(readOnly=True)
        self.code.setFixedHeight(110)
        box.addWidget(self.code)
        row = QHBoxLayout()
        self.wait = label("Waiting for your friend…", "ok")
        row.addWidget(self.wait)
        row.addStretch()
        self.copy_button = button("Copy code", self.copy_code, "primary")
        row.addWidget(self.copy_button)
        box.addLayout(row)
        box.addWidget(label("Works once, for 24 hours, while your app is open. Anyone holding the "
                            "code can use it, so send it to your friend only.", "small", wrap=True))
        box.addStretch()
        return page

    def code_page(self):
        page = QWidget()
        box = QVBoxLayout(page)
        box.setContentsMargins(0, 6, 0, 0)
        box.addWidget(label("Paste the code your friend sent you.", "muted"))
        self.input = QPlainTextEdit(placeholderText=INVITE_PREFIX + "…")
        self.input.setTabChangesFocus(True)
        self.input.setFixedHeight(110)
        box.addWidget(self.input)
        self.status = label("", "error", wrap=True)
        box.addWidget(self.status)
        row = QHBoxLayout()
        row.addStretch()
        self.connect_button = button("Connect", self.connect_now, "primary")
        row.addWidget(self.connect_button)
        box.addLayout(row)
        box.addStretch()
        return page

    def show_page(self, i):
        self.stack.setCurrentIndex(i)
        if i == 0 and not self.code.toPlainText():
            self.code.setPlainText(self.engine.create_invite())
            self.parent().own_code = self.code.toPlainText()
        if i == 1:
            self.input.setFocus()

    def copy_code(self):
        copy(self.code.toPlainText())
        self.copy_button.setText("Copied")

    def connect_now(self):
        self.connect_button.setEnabled(False)
        self.connect_button.setText("Connecting…")
        self.status.setText("")
        code = self.input.toPlainText()

        def work():
            try:
                result = (self.engine.accept_invite(code), "")
            except Exception as e:
                result = ("", str(e))
            try:
                self.finished_connecting.emit(*result)
            except RuntimeError:
                pass        # the dialog was closed meanwhile
        threading.Thread(target=work, daemon=True).start()

    def on_finished(self, cid, error):
        self.connect_button.setEnabled(True)
        self.connect_button.setText("Connect")
        self.status.setText(error)
        if cid:
            self.contact = cid
            self.accept()

    def on_paired(self, cid):
        if self.stack.currentIndex() == 0:
            self.contact = cid
            self.accept()


class SafetyDialog(Dialog):
    def __init__(self, parent, engine, cid):
        super().__init__(parent, "Safety code", 440)
        name, verified = engine.name_of(cid), engine.profile.contacts[cid]["verified"]
        self.box.addWidget(label("Safety code", "h1"))
        self.box.addWidget(label(
            f"Call {name} and compare these numbers. If both of you see the same ones, "
            "nobody is listening in between.", "muted", wrap=True))
        card = QWidget(objectName="card")
        card.setAttribute(Qt.WA_StyledBackground)
        grid = QGridLayout(card)
        grid.setContentsMargins(20, 18, 20, 18)
        grid.setVerticalSpacing(12)
        for i, group in enumerate(engine.safety_code(cid).split()):
            w = label(group, "code")
            w.setAlignment(Qt.AlignCenter)
            grid.addWidget(w, i // 3, i % 3)
        self.box.addWidget(card)
        if verified:
            self.box.addWidget(label(f"You marked {name} as verified.", "ok"))

        def mark():
            engine.set_verified(cid, not verified)
            self.accept()
        self.buttons(button("Close", self.reject),
                     button("Remove verification" if verified else "The codes match", mark,
                            "" if verified else "primary"))



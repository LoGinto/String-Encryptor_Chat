#!/usr/bin/env python3
"""String Encryptor Chat, desktop version. Start with: python gui.py"""
import argparse
import sys
from pathlib import Path

from PySide6.QtCore import QItemSelectionModel, QObject, Qt, Signal
from PySide6.QtGui import QGuiApplication, QKeySequence, QShortcut
from PySide6.QtWidgets import (QApplication, QButtonGroup, QDialog, QHBoxLayout, QLineEdit,
                               QListView, QMainWindow, QMessageBox, QStackedWidget,
                               QSystemTrayIcon, QVBoxLayout, QWidget)

from core import APP_NAME
from core.engine import Engine
from core.store import Profile, ProfileBusy, default_dir
from ui import theme
from ui.chat import ChatDelegate, ChatModel, ChatPage
from ui.dialogs import ConnectDialog, SafetyDialog, SetupDialog, UnlockDialog, ask, ask_text
from ui.pages import SealedPage, SettingsPage
from ui.widgets import Avatar, Toast, button, icon_button, label


class Bridge(QObject):
    """Carries engine events from its threads into the Qt thread."""
    event = Signal(str, object)


class MainWindow(QMainWindow):
    def __init__(self, profile: Profile):
        super().__init__()
        self.setWindowTitle(APP_NAME)
        self.resize(1080, 720)
        self.setMinimumSize(760, 520)
        self.bridge = Bridge()
        self.bridge.event.connect(self.on_event, Qt.QueuedConnection)
        self.engine = Engine(profile, self.bridge.event.emit)
        self.engine.start()
        self.own_code = None
        self.connect_dialog = None

        root = QWidget()
        self.setCentralWidget(root)
        row = QHBoxLayout(root)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(0)
        self.pages = QStackedWidget()
        row.addWidget(self._rail())
        row.addWidget(self.pages, 1)

        chats = QWidget()
        inner = QHBoxLayout(chats)
        inner.setContentsMargins(0, 0, 0, 0)
        inner.setSpacing(0)
        inner.addWidget(self._sidebar())
        self.right = QStackedWidget()
        self.right.addWidget(self._welcome())
        self.chat = ChatPage(self.engine)
        self.chat.menu_action.connect(self.contact_action)
        self.chat.verify.connect(lambda: SafetyDialog(self, self.engine, self.chat.cid).exec())
        self.right.addWidget(self.chat)
        inner.addWidget(self.right, 1)

        self.sealed, self.settings = SealedPage(self.engine), SettingsPage(self.engine)
        for page in (chats, self.sealed, self.settings):
            self.pages.addWidget(page)
        self.toast = Toast(root)
        for signal in (self.chat.problem, self.sealed.toast, self.settings.toast):
            signal.connect(self.toast.say)
        self.settings.renamed.connect(self.refresh_me)

        self.tray = None
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(theme.app_icon(), self)
            self.tray.setToolTip(APP_NAME)
            self.tray.activated.connect(lambda _: self.bring_up())
            self.tray.messageClicked.connect(self.bring_up)
            self.tray.show()
        QShortcut(QKeySequence("Ctrl+N"), self, self.new_chat)
        QShortcut(QKeySequence("Ctrl+F"), self, self.search.setFocus)
        QGuiApplication.instance().applicationStateChanged.connect(lambda _: self.read_current())
        self.refresh_me()
        self.refresh_chats()

    # ---- layout ----
    def _rail(self):
        rail = QWidget(objectName="rail")
        rail.setAttribute(Qt.WA_StyledBackground)
        rail.setFixedWidth(64)
        box = QVBoxLayout(rail)
        box.setContentsMargins(10, 14, 10, 14)
        box.setSpacing(8)
        self.nav = QButtonGroup(self)
        for i, (icon, tip) in enumerate((("chat", "Chats"), ("seal", "Sealed messages"),
                                         ("settings", "Settings"))):
            b = icon_button(icon, tip, size=44)
            b.setCheckable(True)
            self.nav.addButton(b, i)
            box.addWidget(b)
        self.nav.button(0).setChecked(True)
        self.nav.idClicked.connect(self.show_page)
        box.addStretch()
        self.me = Avatar(42)
        box.addWidget(self.me)
        return rail

    def _sidebar(self):
        side = QWidget(objectName="sidebar")
        side.setAttribute(Qt.WA_StyledBackground)
        side.setFixedWidth(300)
        box = QVBoxLayout(side)
        box.setContentsMargins(0, 14, 0, 0)
        box.setSpacing(10)
        head = QHBoxLayout()
        head.setContentsMargins(18, 0, 14, 0)
        head.addWidget(label("Chats", "h1"), 1)
        head.addWidget(icon_button("plus", "New chat (Ctrl+N)", self.new_chat, color=theme.ACCENT))
        box.addLayout(head)
        self.search = QLineEdit(placeholderText="Search", clearButtonEnabled=True)
        self.search.textChanged.connect(self.refresh_chats)
        wrap = QHBoxLayout()
        wrap.setContentsMargins(14, 0, 14, 0)
        wrap.addWidget(self.search)
        box.addLayout(wrap)
        self.list = QListView()
        self.list.setMouseTracking(True)
        self.list.setVerticalScrollMode(QListView.ScrollPerPixel)
        self.list.setAccessibleName("Chats")
        self.model, self.delegate = ChatModel(), ChatDelegate(self)
        self.list.setModel(self.model)
        self.list.setItemDelegate(self.delegate)
        self.list.selectionModel().currentChanged.connect(self._picked)
        box.addWidget(self.list, 1)
        return side

    def _welcome(self):
        page = QWidget(objectName="chatPage")
        page.setAttribute(Qt.WA_StyledBackground)
        box = QVBoxLayout(page)
        box.setSpacing(12)
        box.addStretch()
        title = label("Chat privately with a friend", "h1")
        text = label("Create an invite code and send it to them, or paste the one you got. "
                     "After that you stay connected.", "muted", wrap=True)
        text.setMaximumWidth(400)
        text.setAlignment(Qt.AlignCenter)
        for w in (title, text, button("New chat", self.new_chat, "primary")):
            box.addWidget(w, 0, Qt.AlignCenter)
        box.addStretch()
        return page

    # ---- navigation ----
    def show_page(self, i):
        self.nav.button(i).setChecked(True)
        if i == 1:
            self.sealed.refresh()
        self.pages.setCurrentIndex(i)
        self.read_current()

    def bring_up(self):
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def refresh_me(self):
        self.me.show_person(self.engine.name, "me", True)
        self.me.setToolTip(self.engine.name)

    def refresh_chats(self):
        contacts = self.engine.contacts()
        unread = sum(c["unread"] for c in contacts)
        self.setWindowTitle(f"({unread}) {APP_NAME}" if unread else APP_NAME)
        query = self.search.text().strip().casefold()
        rows = [c for c in contacts if query in c["name"].casefold()]
        select = self.list.selectionModel()
        select.blockSignals(True)
        self.model.show_rows(rows)
        for i, c in enumerate(rows):
            if c["id"] == self.chat.cid:
                select.setCurrentIndex(self.model.index(i), QItemSelectionModel.ClearAndSelect)
        select.blockSignals(False)
        self.list.viewport().update()

    def _picked(self, index, _):
        if index.isValid():
            self.open_chat(index.data(Qt.UserRole)["id"])

    def open_chat(self, cid):
        self.chat.open(cid)
        self.right.setCurrentWidget(self.chat)
        self.show_page(0)
        self.refresh_chats()

    def close_chat(self):
        self.chat.cid = None
        self.right.setCurrentIndex(0)
        self.refresh_chats()

    def looking_at(self, cid) -> bool:
        return (cid is not None and cid == self.chat.cid and self.isActiveWindow()
                and self.pages.currentIndex() == 0)

    def read_current(self):
        if self.looking_at(self.chat.cid):
            self.engine.mark_read(self.chat.cid)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == event.Type.ActivationChange and hasattr(self, "tray"):
            self.read_current()

    # ---- actions ----
    def new_chat(self):
        if self.connect_dialog:
            return
        self.connect_dialog = ConnectDialog(self, self.engine, QGuiApplication.clipboard().text())
        self.connect_dialog.exec()
        cid, self.connect_dialog = self.connect_dialog.contact, None
        if cid in self.engine.profile.contacts:
            self.open_chat(cid)

    def contact_action(self, action):
        cid = self.chat.cid
        name = self.engine.name_of(cid)
        if action == "rename":
            new = ask_text(self, "Rename", "Only you see this name. Leave it empty to use the name "
                           "your friend chose.", name)
            if new is not None:
                self.engine.rename(cid, new)
        elif action == "clear":
            if ask(self, "Clear messages?", f"All messages with {name} are deleted from this PC. "
                   "Your friend keeps their copy.", "Clear messages", danger=True):
                try:
                    self.engine.clear_chat(cid)
                    self.chat.rebuild()
                except ValueError as e:
                    self.toast.say(str(e))
        elif ask(self, "Delete contact?", f"{name} and all messages are deleted from this PC. To chat "
                 "again you need a new invite code.", "Delete contact", danger=True):
            self.close_chat()
            self.engine.remove_contact(cid)

    # ---- engine events ----
    def on_event(self, kind, data):
        cid = data.get("cid")
        if kind == "contacts":
            self.refresh_chats()
            self.chat.refresh_header()
        elif kind == "message":
            if cid == self.chat.cid:
                self.chat.add(data["msg"])
            if self.looking_at(cid):
                self.engine.mark_read(cid)
            elif not data["msg"]["out"]:
                self.notify(cid)
            self.refresh_chats()
        elif kind == "update":
            if cid == self.chat.cid:
                self.chat.update_message(data["msg"])
        elif kind == "typing":
            (self.delegate.typing.add if data["on"] else self.delegate.typing.discard)(cid)
            if cid == self.chat.cid:
                self.chat.show_typing(data["on"])
            self.list.viewport().update()
        elif kind == "paired":
            self.own_code = None
            if self.connect_dialog:
                self.connect_dialog.on_paired(cid)
            self.refresh_chats()
            if data["clash"]:
                QMessageBox.warning(
                    self, "Check who this is",
                    f"You already have a contact called {data['name']}, but this one uses a different "
                    "key. Compare safety codes with them before sharing anything private.")
            else:
                self.toast.say(f"Connected with {data['name']}")
        elif kind == "error":
            self.toast.say(data["text"])

    def notify(self, cid):
        """Says who wrote, never what they wrote."""
        if not self.isActiveWindow():
            QApplication.alert(self)
            if self.tray:
                self.tray.showMessage(APP_NAME, f"New message from {self.engine.name_of(cid)}",
                                      theme.app_icon())

    def closeEvent(self, event):
        busy = any(s.uploads or s.downloads for s in list(self.engine.sessions.values()))
        if busy and not ask(self, "Close now?", "A file is still being transferred. It continues the "
                            "next time you are both online, if message history is on.", "Close"):
            event.ignore()
            return
        self.hide()
        if self.tray:
            self.tray.hide()
        self.engine.stop()
        event.accept()
        QApplication.quit()


def open_profile(folder: Path) -> Profile | None:
    if Profile.exists(folder) and not Profile.has_password(folder):
        return Profile.open(folder)
    dialog = (UnlockDialog if Profile.exists(folder) else SetupDialog)(folder)
    return dialog.profile if dialog.exec() == QDialog.Accepted else None


def make_app() -> QApplication:
    app = QApplication.instance() or QApplication(sys.argv[:1])
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")
    app.setPalette(theme.palette())
    app.setStyleSheet(theme.STYLE)
    app.setWindowIcon(theme.app_icon())
    app.setQuitOnLastWindowClosed(False)
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, default=default_dir(), help="profile folder")
    args = parser.parse_args()
    app = make_app()
    try:
        profile = open_profile(args.profile)
        if not profile:
            return 0
        window = MainWindow(profile)
    except (ProfileBusy, OSError, ValueError) as e:
        QMessageBox.critical(None, APP_NAME, str(e))
        return 1
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

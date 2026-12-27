"""The chat list and the conversation."""
import html
import re
import time
from pathlib import Path

from PySide6.QtCore import (QAbstractListModel, QRect, QRectF, QSize, Qt, QTimer,
                            QUrl, Signal)
from PySide6.QtGui import (QColor, QDesktopServices, QFont, QImageReader, QKeySequence, QPainter,
                           QPixmap)
from PySide6.QtWidgets import (QFileDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QMenu,
                               QPlainTextEdit, QProgressBar, QScrollArea, QStyle,
                               QStyledItemDelegate, QTextBrowser, QVBoxLayout, QWidget)

from . import theme
from .widgets import (Avatar, button, day_text, draw_avatar, icon_button, label, short_time,
                      size_text)

PAGE = 60
EMOJI = ("😀 😂 🙂 😉 😍 😘 😎 🤔 😅 😭 😡 😱 🥳 😴 🙄 🤝 "
         "👍 👎 👏 🙏 💪 👀 👋 ✌️ ❤️ 💔 🔥 ✨ 🎉 💯 ✅ ❌").split()
_URL = re.compile(r"https?://[^\s<>\"]+[^\s<>\".,;:!?)\]}']")
_EMOJI_ONLY = re.compile(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\u200d\ufe0f\s]{1,14}")
FILE_TEXT = {
    "queued": "Waiting for connection", "waiting": "Continues when connected",
    "sending": "Sending", "receiving": "Receiving", "done": "", "failed": "Failed",
    "cancelled": "Cancelled"}


def preview(msg) -> str:
    if not msg:
        return "Say hello"
    body = msg["text"] if msg["kind"] == "text" else f"File: {msg['name']}"
    return ("You: " if msg["out"] else "") + " ".join(body[:200].split())


# ---------------------------------------------------------------- chat list
class ChatModel(QAbstractListModel):
    def __init__(self):
        super().__init__()
        self.rows = []

    def rowCount(self, _=None):
        return len(self.rows)

    def data(self, index, role):
        if role == Qt.UserRole:
            return self.rows[index.row()]
        if role in (Qt.DisplayRole, Qt.AccessibleTextRole):
            return self.rows[index.row()]["name"]
        return None

    def show_rows(self, rows):
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()


class ChatDelegate(QStyledItemDelegate):
    typing: set = set()

    def sizeHint(self, *_):
        return QSize(200, 70)

    def paint(self, p: QPainter, option, index):
        c = index.data(Qt.UserRole)
        p.save()
        p.setRenderHint(QPainter.Antialiasing)
        area = option.rect.adjusted(8, 2, -8, -2)
        back = theme.PANEL
        if option.state & QStyle.State_Selected:
            back = theme.ACCENT_DARK
        elif option.state & QStyle.State_MouseOver:
            back = theme.RAISED
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(back))
        p.drawRoundedRect(area, 10, 10)
        draw_avatar(p, QRectF(area.x() + 10, area.y() + 11, 44, 44), c["name"], c["id"],
                    c["online"], back)
        x, right = area.x() + 66, area.right() - 12
        small, bold = QFont(option.font), QFont(option.font)
        small.setPixelSize(12)
        bold.setPixelSize(14)
        bold.setBold(True)
        soft = QColor(theme.TEXT if back == theme.ACCENT_DARK else theme.MUTED)

        when = short_time(c["when"])
        p.setFont(small)
        p.setPen(soft)
        w = p.fontMetrics().horizontalAdvance(when)
        p.drawText(QRect(right - w, area.y() + 12, w + 2, 20), Qt.AlignVCenter, when)
        p.setFont(bold)
        p.setPen(QColor(theme.TEXT))
        room = right - w - 10 - x
        name = p.fontMetrics().elidedText(c["name"], Qt.ElideRight, room - 20 * c["verified"])
        p.drawText(QRect(x, area.y() + 12, room, 20), Qt.AlignVCenter, name)
        if c["verified"]:
            p.drawPixmap(x + p.fontMetrics().horizontalAdvance(name) + 4, area.y() + 14,
                         theme.icon_pixmap("shield-ok", theme.ACCENT, 16))
        if c["unread"]:
            text = str(min(c["unread"], 999))
            p.setFont(small)
            bw = max(20, p.fontMetrics().horizontalAdvance(text) + 12)
            badge = QRectF(right - bw, area.y() + 35, bw, 20)
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(theme.ACCENT))
            p.drawRoundedRect(badge, 10, 10)
            p.setPen(QColor(theme.ON_ACCENT))
            p.drawText(badge, Qt.AlignCenter, text)
            right -= bw + 8
        font = QFont(option.font)
        font.setPixelSize(13)
        p.setFont(font)
        typing = c["id"] in self.typing
        p.setPen(QColor(theme.ACCENT) if typing and back != theme.ACCENT_DARK else soft)
        text = "typing…" if typing else preview(c["last"])
        p.drawText(QRect(x, area.y() + 34, right - x, 22), Qt.AlignVCenter,
                   p.fontMetrics().elidedText(text, Qt.ElideRight, right - x))
        p.restore()


# ---------------------------------------------------------------- bubbles
class BubbleText(QTextBrowser):
    """Selectable text that takes exactly the space it needs and wraps long words."""

    def __init__(self, text: str):
        super().__init__()
        self.setObjectName("bubbleText")
        self.setOpenLinks(False)
        self.anchorClicked.connect(QDesktopServices.openUrl)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setLineWrapMode(QTextBrowser.FixedPixelWidth)
        self.setFrameShape(QFrame.NoFrame)
        self.viewport().setAutoFillBackground(False)
        self.document().setDocumentMargin(0)
        size = 32 if _EMOJI_ONLY.fullmatch(text) and text.strip() else 14
        parts, end = [], 0
        for m in _URL.finditer(text):       # only http(s) becomes a link, shown exactly as it is
            url = html.escape(m.group())
            parts += [html.escape(text[end:m.start()]),
                      f'<a href="{url}" style="color:#9fe8d6">{url}</a>']
            end = m.end()
        parts.append(html.escape(text[end:]))
        self.setHtml(f'<div style="white-space:pre-wrap; font-size:{size}px; color:{theme.TEXT}">'
                     + "".join(parts).replace("\n", "<br>") + "</div>")

    def fit(self, width: int):
        doc = self.document()
        doc.setTextWidth(-1)
        width = min(width, int(doc.idealWidth()) + 2)
        self.setLineWrapColumnOrWidth(width)
        doc.setTextWidth(width)
        self.setFixedSize(width, int(doc.size().height()) + 1)

    def wheelEvent(self, event):
        event.ignore()

    def contextMenuEvent(self, event):
        menu = QMenu(self)
        if self.textCursor().hasSelection():
            menu.addAction("Copy", self.copy)
        else:
            menu.addAction("Copy message", lambda: (self.selectAll(), self.copy(), self.clear_selection()))
        menu.exec(event.globalPos())

    def clear_selection(self):
        cursor = self.textCursor()
        cursor.clearSelection()
        self.setTextCursor(cursor)

    def focusOutEvent(self, event):
        super().focusOutEvent(event)
        if event.reason() != Qt.PopupFocusReason:
            self.clear_selection()


class Bubble(QWidget):
    def __init__(self, chat: "ChatPage", msg: dict):
        super().__init__()
        self.chat, self.msg = chat, msg
        row = QHBoxLayout(self)
        row.setContentsMargins(0, 0, 0, 0)
        self.frame = QFrame(objectName="bubbleOut" if msg["out"] else "bubbleIn")
        box = QVBoxLayout(self.frame)
        box.setContentsMargins(13, 9, 13, 7)
        box.setSpacing(4)
        self.text = self.image = None
        if msg["kind"] == "text":
            self.text = BubbleText(msg["text"])
            box.addWidget(self.text)
        else:
            self._build_file(box)
        self.stamp = label("", "stamp")
        self.stamp.setAlignment(Qt.AlignRight)
        box.addWidget(self.stamp)
        if msg["out"]:
            row.addStretch(1)
        row.addWidget(self.frame)
        if not msg["out"]:
            row.addStretch(1)
        self.refresh()

    def _build_file(self, box):
        self.image = QLabel()
        self.image.hide()
        box.addWidget(self.image)
        row = QHBoxLayout()
        row.setSpacing(10)
        icon = QLabel()
        icon.setPixmap(theme.icon_pixmap("file", theme.TEXT, 28))
        row.addWidget(icon)
        names = QVBoxLayout()
        names.setSpacing(1)
        self.title = label("", "", select=True)
        self.title.setText(self.title.fontMetrics().elidedText(
            self.msg["name"], Qt.ElideMiddle, 250))
        self.title.setToolTip(html.escape(self.msg["name"]))
        self.detail = label("", "stamp")
        names.addWidget(self.title)
        names.addWidget(self.detail)
        row.addLayout(names, 1)
        box.addLayout(row)
        self.bar = QProgressBar(textVisible=False, maximum=1000)
        box.addWidget(self.bar)
        row = QHBoxLayout()
        row.setSpacing(8)
        cid, mid, engine = self.chat.cid, self.msg["id"], self.chat.engine
        self.accept = button("Accept", lambda: engine.accept_file(cid, mid))
        self.cancel = button("Cancel", lambda: engine.cancel_file(cid, mid))
        self.folder = button("Show in folder", lambda: QDesktopServices.openUrl(
            QUrl.fromLocalFile(str(Path(self.msg["path"]).parent))))
        for b in (self.accept, self.cancel, self.folder):
            row.addWidget(b)
        row.addStretch()
        box.addLayout(row)
        self.frame.setMinimumWidth(280)

    def _show_image(self):
        path = Path(self.msg["path"])
        if self.image.isVisibleTo(self) or path.suffix.lower() not in (
                ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp") or not path.is_file():
            return
        reader = QImageReader(str(path))
        reader.setAutoTransform(True)
        size = reader.size()
        if not size.isValid() or size.width() * size.height() > 60_000_000:
            return
        if size.width() > 640 or size.height() > 640:
            reader.setScaledSize(size.scaled(640, 640, Qt.KeepAspectRatio))
        image = reader.read()
        if not image.isNull():
            pix = QPixmap.fromImage(image)
            if max(pix.width(), pix.height()) > 320:
                pix.setDevicePixelRatio(max(pix.width(), pix.height()) / 320)
            self.image.setPixmap(pix)
            self.image.show()

    def refresh(self):
        m = self.msg
        stamp = time.strftime("%H:%M", time.localtime(m["ts"]))
        if m["out"] and m["kind"] == "text":
            stamp += {"queued": "  · waiting", "delivered": "  ✓", "read": "  ✓✓"}[m["status"]]
            self.stamp.setToolTip({"queued": "Sent when your friend is online",
                                   "delivered": "Delivered", "read": "Read"}[m["status"]])
        self.stamp.setText(stamp)
        if m["kind"] == "text":
            return
        state, size = m["status"], size_text(m["size"])
        active = state in ("sending", "receiving")
        text = ("Waiting for an answer" if m["out"] else "Wants to send you this") \
            if state == "offered" else FILE_TEXT[state]
        self.detail.setText(f"{text} · {size_text(m['done'])} of {size}" if active
                            else " · ".join(filter(None, (size, text))))
        self.bar.setVisible(active)
        self.bar.setValue(1000 * m["done"] // max(m["size"], 1))
        self.accept.setVisible(state == "offered" and not m["out"])
        self.cancel.setText("Decline" if state == "offered" and not m["out"] else "Cancel")
        self.cancel.setVisible(state in ("queued", "offered", "waiting") or active)
        self.folder.setVisible(state == "done" and bool(m["path"]))
        if state == "done" or m["out"]:
            self._show_image()

    def fit(self, width):
        if self.text:
            self.text.fit(width)


# ---------------------------------------------------------------- composer
class Composer(QPlainTextEdit):
    submitted = Signal()
    files = Signal(list)

    def __init__(self):
        super().__init__(placeholderText="Write a message")
        self.setAcceptDrops(False)          # the whole page accepts drops
        self.setAccessibleName("Message")
        self.textChanged.connect(self.grow)
        self.grow()

    def grow(self):
        lines = max(self.document().size().height(), 1)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded if lines > 7 else Qt.ScrollBarAlwaysOff)
        lines = min(lines, 7)
        self.setFixedHeight(int(lines * self.fontMetrics().lineSpacing()) + 28)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if event.size().width() != event.oldSize().width():
            self.grow()

    def keyPressEvent(self, event):
        if event.key() in (Qt.Key_Return, Qt.Key_Enter) and not event.modifiers() & (
                Qt.ShiftModifier | Qt.ControlModifier):
            self.submitted.emit()
        elif event.matches(QKeySequence.InsertParagraphSeparator) or \
                event.key() in (Qt.Key_Return, Qt.Key_Enter):
            self.insertPlainText("\n")
        else:
            super().keyPressEvent(event)

    def insertFromMimeData(self, mime):
        paths = [u.toLocalFile() for u in mime.urls() if u.isLocalFile()]
        if paths:
            self.files.emit(paths)
        else:
            super().insertFromMimeData(mime)


# ---------------------------------------------------------------- conversation
class ChatPage(QWidget):
    menu_action = Signal(str)       # "rename", "clear" or "remove"
    verify = Signal()
    problem = Signal(str)

    def __init__(self, engine):
        super().__init__(objectName="chatPage")
        self.setAttribute(Qt.WA_StyledBackground)
        self.setAcceptDrops(True)
        self.engine, self.cid = engine, None
        self.bubbles, self.drafts = {}, {}
        self.shown, self.last_day, self.stick = PAGE, "", True

        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(0)
        box.addWidget(self._header())
        self.scroll = QScrollArea(widgetResizable=True)
        self.scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.scroll.setFocusPolicy(Qt.NoFocus)
        bar = self.scroll.verticalScrollBar()
        bar.valueChanged.connect(self._scrolled)
        bar.rangeChanged.connect(lambda _, high: self.stick and bar.setValue(high))
        box.addWidget(self.scroll, 1)
        box.addWidget(self._composer())
        self.jump = icon_button("down", "Newest messages", self.to_bottom, 40, "send", theme.ON_ACCENT)
        self.jump.setParent(self)
        self.jump.hide()
        self.hint = label("Drop files to send them", "dropHint")
        self.hint.setAlignment(Qt.AlignCenter)
        self.hint.setParent(self)
        self.hint.hide()
        self.typing_timer = QTimer(self, singleShot=True, interval=5000,
                                   timeout=lambda: self.show_typing(False))

    def _header(self):
        head = QWidget(objectName="header")
        head.setAttribute(Qt.WA_StyledBackground)
        head.setFixedHeight(66)
        row = QHBoxLayout(head)
        row.setContentsMargins(18, 0, 14, 0)
        row.setSpacing(12)
        self.avatar = Avatar(42)
        names = QVBoxLayout()
        names.setSpacing(1)
        self.title, self.state = label("", "h2"), label("", "small")
        names.addStretch()
        names.addWidget(self.title)
        names.addWidget(self.state)
        names.addStretch()
        self.shield = icon_button("shield", "Safety code", self.verify.emit)
        self.more = icon_button("more", "More", self._menu)
        row.addWidget(self.avatar)
        row.addLayout(names, 1)
        row.addWidget(self.shield)
        row.addWidget(self.more)
        return head

    def _composer(self):
        foot = QWidget(objectName="composer")
        foot.setAttribute(Qt.WA_StyledBackground)
        row = QHBoxLayout(foot)
        row.setContentsMargins(12, 10, 14, 10)
        row.setSpacing(6)
        self.edit = Composer()
        self.edit.submitted.connect(self.send)
        self.edit.files.connect(self.send_files)
        self.edit.textChanged.connect(self._typed)
        self.emoji = icon_button("smile", "Emoji", self._emoji_menu)
        for w in (icon_button("attach", "Send files", self._choose_files), self.emoji):
            row.addWidget(w, 0, Qt.AlignBottom)
        row.addWidget(self.edit, 1)
        row.addWidget(icon_button("send", "Send", self.send, 40, "send", theme.ON_ACCENT),
                      0, Qt.AlignBottom)
        return foot

    # ---- opening and drawing ----
    def open(self, cid):
        if self.cid:
            self.drafts[self.cid] = self.edit.toPlainText()
        self.cid = None                 # restoring a draft is not typing
        self.edit.setPlainText(self.drafts.get(cid, ""))
        self.edit.moveCursor(self.edit.textCursor().MoveOperation.End)
        self.cid, self.shown = cid, PAGE
        self.show_typing(False)
        self.rebuild()
        self.edit.setFocus()

    def rebuild(self):
        """Draws the newest `shown` messages."""
        self.bubbles, self.last_day, self.stick, self.note = {}, "", True, None
        body = QWidget(objectName="messages")
        self.column = QVBoxLayout(body)
        self.column.setContentsMargins(22, 16, 22, 16)
        self.column.setSpacing(5)
        self.column.addStretch()
        msgs = self.engine.messages(self.cid)
        if len(msgs) > self.shown:
            self.column.addWidget(button("Show earlier messages", self._earlier), 0, Qt.AlignCenter)
        elif not msgs:
            self.note = label("Messages are encrypted here and opened only on your friend's PC", "day")
            self.column.addWidget(self.note, 0, Qt.AlignCenter)
        for msg in msgs[-self.shown:]:
            self._append(msg)
        self.scroll.setWidget(body)
        self.refresh_header()

    def _earlier(self):
        bar = self.scroll.verticalScrollBar()
        from_end = bar.maximum() - bar.value()
        self.shown += PAGE
        self.rebuild()
        self.stick = False
        QTimer.singleShot(0, lambda: bar.setValue(bar.maximum() - from_end))

    def _append(self, msg):
        if self.note:
            self.note.deleteLater()
            self.note = None
        day = day_text(msg["ts"])
        if day != self.last_day:
            self.last_day = day
            self.column.addWidget(label(day, "day"), 0, Qt.AlignCenter)
        bubble = self.bubbles[msg["id"]] = Bubble(self, msg)
        bubble.fit(self._bubble_width())
        self.column.addWidget(bubble)

    def _bubble_width(self):
        return max(160, min(560, int((self.width() - 60) * 0.72)))

    def add(self, msg):
        if msg["id"] not in self.bubbles:
            if msg["out"]:
                self.stick = True
            self._append(msg)

    def update_message(self, msg):
        bubble = self.bubbles.get(msg["id"])
        if bubble:
            bubble.msg = msg
            bubble.refresh()

    def refresh_header(self):
        contact = self.engine.profile.contacts.get(self.cid)
        if not contact:
            return
        name, online = self.engine.name_of(self.cid), self.engine.online(self.cid)
        self.title.setText(name)
        self.avatar.show_person(name, self.cid, online)
        if not self.typing_timer.isActive():
            self.state.setText("Online" if online else
                               "Offline, messages will wait")
        ok = contact["verified"]
        self.shield.setIcon(theme.icon("shield-ok" if ok else "shield",
                                       theme.ACCENT if ok else theme.MUTED))
        self.shield.setToolTip("Verified. Show safety code" if ok else "Compare safety codes")

    def show_typing(self, on):
        if on:
            self.typing_timer.start()
            self.state.setText("typing…")
        else:
            self.typing_timer.stop()
            self.refresh_header()

    # ---- scrolling ----
    def _scrolled(self, value):
        self.stick = value >= self.scroll.verticalScrollBar().maximum() - 30
        self.jump.setVisible(not self.stick)

    def to_bottom(self):
        self.stick = True
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def resizeEvent(self, event):
        super().resizeEvent(event)
        for bubble in self.bubbles.values():
            bubble.fit(self._bubble_width())
        self.jump.move(self.width() - 62, self.height() - 130)
        self.hint.setGeometry(self.rect().adjusted(20, 20, -20, -20))

    # ---- actions ----
    def _typed(self):
        if self.cid and self.edit.toPlainText().strip():
            self.engine.typing(self.cid)

    def send(self):
        text = self.edit.toPlainText()
        if not text.strip():
            return
        try:
            self.engine.send_text(self.cid, text)
        except ValueError as e:
            self.problem.emit(str(e))
        else:
            cid, self.cid = self.cid, None
            self.edit.clear()
            self.cid = cid

    def send_files(self, paths):
        for path in paths:
            try:
                self.engine.send_file(self.cid, path)
            except (ValueError, OSError) as e:
                self.problem.emit(str(e))

    def _choose_files(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Send files", str(Path.home()))
        self.send_files(paths)

    def _emoji_menu(self):
        popup = QFrame(self, Qt.Popup)
        popup.setAttribute(Qt.WA_DeleteOnClose)
        popup.setObjectName("card")
        grid = QGridLayout(popup)
        grid.setSpacing(2)
        for i, char in enumerate(EMOJI):
            b = button(char, lambda c=char: self.edit.insertPlainText(c), "flat")
            b.setFixedSize(38, 38)
            b.setStyleSheet("font-size: 21px;")
            grid.addWidget(b, i // 8, i % 8)
        popup.adjustSize()
        popup.move(self.emoji.mapToGlobal(self.emoji.rect().topLeft()) -
                   popup.rect().bottomLeft())
        popup.show()

    def _menu(self):
        menu = QMenu(self)
        for text, action in (("Rename", "rename"), ("Clear messages", "clear"),
                             ("Delete contact", "remove")):
            menu.addAction(text, lambda a=action: self.menu_action.emit(a))
        menu.exec(self.more.mapToGlobal(self.more.rect().bottomLeft()))

    def dragEnterEvent(self, event):
        if self.cid and any(u.isLocalFile() for u in event.mimeData().urls()):
            event.acceptProposedAction()
            self.hint.show()
            self.hint.raise_()

    def dragLeaveEvent(self, _):
        self.hint.hide()

    def dropEvent(self, event):
        self.hint.hide()
        self.send_files([u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()])

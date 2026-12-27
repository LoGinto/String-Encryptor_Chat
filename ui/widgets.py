"""Small building blocks used all over the interface."""
import hashlib
import time

from PySide6.QtCore import QRectF, QSize, Qt, QTimer
from PySide6.QtGui import QColor, QFont, QGuiApplication, QPainter
from PySide6.QtWidgets import QFrame, QLabel, QLineEdit, QPushButton, QWidget

from . import theme


def label(text="", name="", wrap=False, select=False) -> QLabel:
    w = QLabel(text)
    w.setTextFormat(Qt.PlainText)       # names come from other people, never treat as HTML
    w.setObjectName(name)
    w.setWordWrap(wrap)
    if select:
        w.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return w


def button(text, on_click=None, name="") -> QPushButton:
    w = QPushButton(text)
    w.setObjectName(name)
    w.setCursor(Qt.PointingHandCursor)
    if on_click:
        w.clicked.connect(lambda: on_click())
    return w


def icon_button(icon, tip, on_click=None, size=40, name="flat", color=theme.MUTED) -> QPushButton:
    w = button("", on_click, name)
    w.setIcon(theme.icon(icon, color, theme.ACCENT if name == "flat" else ""))
    w.setIconSize(QSize(22, 22))
    w.setFixedSize(size, size)
    w.setToolTip(tip)
    w.setAccessibleName(tip)
    return w


def password_edit(placeholder) -> QLineEdit:
    w = QLineEdit()
    w.setEchoMode(QLineEdit.Password)
    w.setPlaceholderText(placeholder)
    return w


def line() -> QFrame:
    w = QFrame()
    w.setFixedHeight(1)
    w.setStyleSheet(f"background: {theme.LINE};")
    return w


def copy(text: str):
    QGuiApplication.clipboard().setText(text)


def size_text(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def day_text(ts: float) -> str:
    day, today = time.localtime(ts), time.localtime()
    if day[:3] == today[:3]:
        return "Today"
    if day[:3] == time.localtime(time.time() - 86400)[:3]:
        return "Yesterday"
    return time.strftime("%d %B" if day[0] == today[0] else "%d %B %Y", day)


def short_time(ts: float) -> str:
    day = day_text(ts)
    if day == "Today":
        return time.strftime("%H:%M", time.localtime(ts))
    return day if day == "Yesterday" else time.strftime("%d.%m.%y", time.localtime(ts))


def draw_avatar(p: QPainter, rect: QRectF, name: str, key: str, online=False, ring=theme.PANEL):
    p.save()
    p.setRenderHint(QPainter.Antialiasing)
    p.setPen(Qt.NoPen)
    n = hashlib.sha256(key.encode()).digest()[0]
    p.setBrush(QColor(theme.AVATARS[n % len(theme.AVATARS)]))
    p.drawEllipse(rect)
    words = name.split()
    initials = "".join(w[0] for w in (words[:1] + words[1:][-1:])).upper()
    font = QFont(p.font())
    font.setPixelSize(int(rect.height() * 0.38))
    font.setBold(True)
    p.setFont(font)
    p.setPen(QColor("#ffffff"))
    p.drawText(rect, Qt.AlignCenter, initials)
    if online:
        size = rect.height() * 0.3
        dot = QRectF(rect.right() - size, rect.bottom() - size, size, size)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(ring))
        p.drawEllipse(dot.adjusted(-2, -2, 2, 2))
        p.setBrush(QColor(theme.ACCENT))
        p.drawEllipse(dot)
    p.restore()


class Avatar(QWidget):
    def __init__(self, size=40):
        super().__init__()
        self.setFixedSize(size, size)
        self.name, self.key, self.online = "", "", False

    def show_person(self, name, key, online=False):
        self.name, self.key, self.online = name, key, online
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        draw_avatar(p, QRectF(self.rect()).adjusted(1, 1, -1, -1), self.name, self.key, self.online)


class Toast(QLabel):
    """A short message at the bottom of the window that goes away by itself."""

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("toast")
        self.setTextFormat(Qt.PlainText)
        self.setWordWrap(True)
        self.setAlignment(Qt.AlignCenter)
        self.setAttribute(Qt.WA_TransparentForMouseEvents)
        self.timer = QTimer(self, singleShot=True, timeout=self.hide)
        self.hide()

    def say(self, text):
        self.setText(text)
        room = self.parentWidget().size()
        width = min(self.fontMetrics().horizontalAdvance(text) + 44, 520, room.width() - 40)
        self.setFixedWidth(width)
        self.setFixedHeight(max(self.heightForWidth(width), 40))
        self.move((room.width() - width) // 2, room.height() - self.height() - 90)
        self.show()
        self.raise_()
        self.timer.start(2500 + 45 * len(text))

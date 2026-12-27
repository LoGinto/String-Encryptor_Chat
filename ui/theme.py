"""Colors, icons and the style sheet, in one place."""
from pathlib import Path

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QColor, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtSvg import QSvgRenderer

BG = "#14181b"            # chat background
PANEL = "#1b2125"         # sidebar, header, cards
RAISED = "#262e33"        # inputs, incoming bubbles
HOVER = "#2f393f"
LINE = "#2a3338"
TEXT = "#e8eeee"
MUTED = "#93a3a6"
ACCENT = "#35c2a1"
ACCENT_DARK = "#1c6354"   # own bubbles, selected chat
ON_ACCENT = "#07211b"
DANGER = "#f0806c"
WARN = "#e9b65a"
AVATARS = ["#d9795d", "#c99a3b", "#6fa85a", "#3f9f8f", "#4b8fc4", "#8577c9", "#c1699b"]

_CHECK = (Path(__file__).parent / "check.svg").as_posix()

_ICONS = {      # 24x24, drawn with strokes
    "chat": '<path d="M4 5h16v11H10l-5 4v-4H4z"/>',
    "seal": '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "settings": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9"/><circle cx="15" cy="7" r="2"/>'
                '<circle cx="9" cy="17" r="2"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "send": '<path d="M4 12l16-8-5 16-4-6z"/>',
    "attach": '<path d="M19 11l-7.5 7.5a4.5 4.5 0 0 1-6.4-6.4L13 4.3a3 3 0 0 1 4.3 4.3'
              'L9.5 16.3a1.5 1.5 0 0 1-2.100-2.100L14 7.5"/>',
    "smile": '<circle cx="12" cy="12" r="8.5"/><path d="M8.5 14a4 4 0 0 0 7 0"/>'
             '<path d="M9 9.5v.2M15 9.5v.2"/>',
    "shield": '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/>',
    "shield-ok": '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
    "more": '<path d="M12 5.5v.2M12 12v.2M12 18.5v.2"/>',
    "file": '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
    "down": '<path d="M12 5v13M6 12l6 6 6-6"/>',
}


def icon_pixmap(name: str, color: str = MUTED, size: int = 24, scale: float = 2.0) -> QPixmap:
    svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
           f'stroke="{color}" stroke-width="1.8" stroke-linecap="round" '
           f'stroke-linejoin="round">{_ICONS[name]}</svg>')
    pix = QPixmap(int(size * scale), int(size * scale))
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    QSvgRenderer(QByteArray(svg.encode())).render(p, QRectF(pix.rect()))
    p.end()
    pix.setDevicePixelRatio(scale)
    return pix


def icon(name: str, color: str = MUTED, checked: str = "") -> QIcon:
    result = QIcon(icon_pixmap(name, color))
    if checked:
        result.addPixmap(icon_pixmap(name, checked), QIcon.Normal, QIcon.On)
    return result


def palette() -> QPalette:
    """For the few things the style sheet does not cover, such as system dialogs."""
    p = QPalette()
    for role, color in ((QPalette.Window, PANEL), (QPalette.Base, RAISED),
                        (QPalette.AlternateBase, PANEL), (QPalette.Button, RAISED),
                        (QPalette.Text, TEXT), (QPalette.WindowText, TEXT),
                        (QPalette.ButtonText, TEXT), (QPalette.PlaceholderText, MUTED),
                        (QPalette.Highlight, ACCENT), (QPalette.HighlightedText, ON_ACCENT),
                        (QPalette.Link, ACCENT)):
        p.setColor(role, QColor(color))
    return p


def app_icon() -> QIcon:
    pix = QPixmap(128, 128)
    pix.fill(Qt.transparent)
    p = QPainter(pix)
    p.setRenderHint(QPainter.Antialiasing)
    p.setPen(Qt.NoPen)
    p.setBrush(ACCENT)
    p.drawRoundedRect(4, 4, 120, 120, 30, 30)
    p.drawPixmap(24, 24, icon_pixmap("seal", ON_ACCENT, 80, 1))
    p.end()
    return QIcon(pix)


STYLE = f"""
* {{ font-size: 14px; color: {TEXT}; outline: none; }}
QMainWindow, QDialog, #chatPage, #page {{ background: {BG}; }}
QToolTip {{ background: {RAISED}; color: {TEXT}; border: 1px solid {LINE}; padding: 4px; }}
#rail, #sidebar, #header, #composer, #card {{ background: {PANEL}; }}
#rail {{ border-right: 1px solid {LINE}; }}
#sidebar {{ border-right: 1px solid {LINE}; }}
#header {{ border-bottom: 1px solid {LINE}; }}
#composer {{ border-top: 1px solid {LINE}; }}
#card {{ border-radius: 12px; }}
QLabel {{ background: transparent; }}
#h1 {{ font-size: 24px; font-weight: 600; }}
#h2 {{ font-size: 16px; font-weight: 600; }}
#muted {{ color: {MUTED}; }}
#small {{ color: {MUTED}; font-size: 12px; }}
#error {{ color: {DANGER}; }}
#warn {{ color: {WARN}; }}
#ok {{ color: {ACCENT}; }}
#code {{ font-family: "Cascadia Mono", "Consolas", "DejaVu Sans Mono", monospace; font-size: 22px; }}

QPushButton {{ background: {RAISED}; border: none; border-radius: 8px; padding: 9px 16px; }}
QPushButton:hover {{ background: {HOVER}; }}
QPushButton:focus {{ border: 1px solid {ACCENT}; padding: 8px 15px; }}
QPushButton:disabled {{ color: {MUTED}; background: {PANEL}; }}
#primary {{ background: {ACCENT}; color: {ON_ACCENT}; font-weight: 600; }}
#primary:hover {{ background: #4bd3b3; }}
#primary:disabled {{ background: {RAISED}; color: {MUTED}; }}
#danger {{ color: {DANGER}; }}
#flat {{ background: transparent; padding: 0; border-radius: 10px; }}
#flat:hover {{ background: {HOVER}; }}
#flat:checked {{ background: {RAISED}; }}
#send {{ background: {ACCENT}; border-radius: 20px; padding: 0; }}
#send:hover {{ background: #4bd3b3; }}
#tab {{ background: transparent; color: {MUTED}; border-radius: 8px; }}
#tab:checked {{ background: {RAISED}; color: {TEXT}; }}

QLineEdit, QPlainTextEdit, QComboBox {{
  background: {RAISED}; border: 1px solid transparent; border-radius: 8px; padding: 9px 11px;
  selection-background-color: {ACCENT}; selection-color: {ON_ACCENT}; }}
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus {{ border: 1px solid {ACCENT}; }}
QComboBox::drop-down {{ border: none; width: 26px; }}
QComboBox QAbstractItemView {{ background: {RAISED}; border: 1px solid {LINE};
  selection-background-color: {ACCENT_DARK}; }}
QCheckBox {{ spacing: 10px; }}
QCheckBox::indicator {{ width: 18px; height: 18px; border-radius: 5px; border: 1px solid {MUTED};
  background: {RAISED}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; image: url("{_CHECK}"); }}
QMenu {{ background: {RAISED}; border: 1px solid {LINE}; padding: 6px; }}
QMenu::item {{ padding: 8px 22px; border-radius: 6px; }}
QMenu::item:selected {{ background: {HOVER}; }}
QMenu::separator {{ height: 1px; background: {LINE}; margin: 5px 8px; }}

QListView, QScrollArea, #messages {{ background: transparent; border: none; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: {HOVER}; border-radius: 3px; min-height: 30px; }}
QScrollBar::handle:vertical:hover {{ background: {MUTED}; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{
  background: none; height: 0; }}
QProgressBar {{ background: rgba(0,0,0,80); border: none; border-radius: 3px; max-height: 6px; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 3px; }}

#bubbleIn {{ background: {RAISED}; border-radius: 14px; }}
#bubbleOut {{ background: {ACCENT_DARK}; border-radius: 14px; }}
#bubbleIn QPushButton, #bubbleOut QPushButton {{ background: rgba(255,255,255,26); padding: 6px 12px; }}
#bubbleIn QPushButton:hover, #bubbleOut QPushButton:hover {{ background: rgba(255,255,255,45); }}
#bubbleText {{ background: transparent; border: none; }}
#stamp {{ color: rgba(232,238,238,165); font-size: 11px; }}
#day {{ background: {PANEL}; color: {MUTED}; border-radius: 10px; padding: 4px 12px; font-size: 12px; }}
#toast {{ background: {HOVER}; border: 1px solid {MUTED}; border-radius: 10px; padding: 10px 18px; }}
#dropHint {{ background: rgba(20,24,27,225); border: 2px dashed {ACCENT}; border-radius: 16px;
  font-size: 20px; }}
"""

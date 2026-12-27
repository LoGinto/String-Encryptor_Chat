# String Encryptor Chat

A private messenger for PC. Messages and files go straight from your computer to your friend's,
encrypted end to end. No account and no server.

There are two versions. They do the same things and can talk to each other:

| | Start with | Needs |
|---|---|---|
| Desktop | `python gui.py` | `pip install -r requirements.txt` |
| Terminal | `python cli.py` | `pip install -r requirements-cli.txt` |

Python 3.10 or newer, on Windows or Linux. On Linux with X11 the desktop version may also need
`sudo apt install libxcb-cursor0`.

## Connecting with a friend

1. Press **+** and send the invite code to your friend (terminal: `/invite`).
2. Your friend presses **+**, opens *I have a code* and pastes it (terminal: `/add CODE`).

That is needed only once. From then on you are contacts: the apps find each other, reconnect by
themselves, and deliver messages that were written while the other person was offline.

An invite works once, for 24 hours, and only while your app is open. Send it over something you
trust, because whoever uses it first becomes your contact. To be completely sure, compare the
**safety code** (shield button, or `/code`) in a call.

### Different networks

On the same network it just works; allow the app if Windows Firewall asks. Over the internet, either:

- install [Tailscale](https://tailscale.com) on both PCs, which needs no router setup, or
- one of you forwards TCP port 5555 in the router and enters the public address in *Settings* before
  making the invite.

## Features

- Delivered and read ticks, typing indicator, unread counters, notifications
- Files of any size with progress; interrupted transfers continue where they stopped
- Automatic reconnect and waiting messages
- Optional encrypted history, off by default. When it is off, messages disappear when the app closes,
  including ones that are not delivered yet
- Optional profile password
- **Sealed messages**: encrypt a text for one person or with a password, and send it any way you like

```
python cli.py key
python cli.py encrypt --to Anna -o message.txt
python cli.py encrypt --password
python cli.py decrypt -i message.txt
```

Never share anything from your profile folder. Your friends only need your *public* key.

Two profiles on one PC, handy for trying it out: `python gui.py --profile test1`

## How it is protected

- Every connection uses fresh X25519 keys, so an identity key stolen later does not open old traffic
- Both people sign the handshake with Ed25519, which stops anyone from sitting in the middle
- AES-256-GCM with separate keys per direction and counters against replay
- Profile and history are encrypted on disk. **Without a profile password** the key lies next to them,
  so set one if other people use your PC

What it does not do: hide that two IP addresses are talking, or protect a PC that already has malware.
The protocol uses standard, well-tested building blocks, but nobody has audited it independently.

## Development

```
core/    encryption, protocol, storage, messenger engine (shared by both versions)
ui/      desktop interface
tests/   pip install pytest, then: python -m pytest
legacy/  the original scripts; they cannot talk to this version
```

Building an EXE:

```
pip install pyinstaller
pyinstaller --onefile --windowed --name StringEncryptorChat --add-data "ui/check.svg:ui" gui.py
pyinstaller --onefile --name StringEncryptorChat-cli cli.py
```

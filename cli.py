#!/usr/bin/env python3
"""String Encryptor Chat, terminal version.

    python cli.py              chat
    python cli.py key          show your public key
    python cli.py encrypt      seal a text for a contact, a public key or a password
    python cli.py decrypt      open a sealed text
"""
import argparse
import getpass
import os
import sys
import time
from pathlib import Path

from core import APP_NAME, VERSION
from core.crypto import b64d, b64e, decode_key, encode_key, generate_password
from core.engine import Engine
from core.sealed import END, needs_password, open_sealed, seal_for, seal_password
from core.store import Profile, ProfileBusy, WrongPassword, default_dir

HELP = """
  Connect
    /invite               make a code to send to a friend (works once, for 24 hours)
    /add CODE             connect with a friend's code
  Chat
    /chats                list your chats
    /open NAME or NUMBER  switch to a chat, then just type
    /close                leave the chat
    /history [COUNT]      show earlier messages
  Files (the newest one, or a number from /files)
    /send PATH            send a file
    /files                list the files in this chat
    /accept [N]  /cancel [N]
  Contact
    /code                 show the safety code to compare
    /verify               mark the codes as matching
    /rename NAME          your own name for this contact
    /remove               delete the contact and the chat
  You
    /name NAME  /history-on  /history-off  /password  /quit
"""
TICKS = {"queued": "waiting", "delivered": "delivered", "read": "read"}
FILE_STATES = {"queued": "waiting for connection", "offered": "waiting for an answer",
               "waiting": "continues when connected", "sending": "sending",
               "receiving": "receiving", "done": "finished", "failed": "failed",
               "cancelled": "cancelled"}


def size_text(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


class Terminal:
    """Line input that is not disturbed by messages arriving meanwhile."""

    def __init__(self):
        self.session = None
        self.color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        if sys.stdin.isatty() and sys.stdout.isatty():
            try:
                from prompt_toolkit import PromptSession
                self.session = PromptSession()
            except ImportError:
                print("(Install prompt_toolkit for a nicer input line)")

    def paint(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.color else text

    def show(self, text: str = ""):
        if self.session:
            from prompt_toolkit import print_formatted_text
            from prompt_toolkit.formatted_text import ANSI
            print_formatted_text(ANSI(text))
        else:
            print(text, flush=True)

    def ask(self, prompt: str) -> str:
        if self.session:
            from prompt_toolkit.patch_stdout import patch_stdout
            with patch_stdout():
                return self.session.prompt(prompt)
        return input(prompt)


class ChatApp:
    def __init__(self, profile: Profile):
        self.term = Terminal()
        self.current = None
        self.typing = set()
        self.reported = {}
        self.engine = Engine(profile, self.on_event)

    # ---- output ----
    def info(self, text):
        self.term.show(self.term.paint("36", text))

    def error(self, text):
        self.term.show(self.term.paint("31", f"! {text}"))

    def show_message(self, cid, msg, with_chat=False):
        who = "You" if msg["out"] else self.engine.name_of(cid)
        when = time.strftime("%H:%M", time.localtime(msg["ts"]))
        place = f" (chat with {self.engine.name_of(cid)})" if with_chat and msg["out"] else ""
        if msg["kind"] == "text":
            body = msg["text"].replace("\n", "\n        ")
            state = TICKS.get(msg["status"], "")
        else:
            body = f"[file] {msg['name']} ({size_text(msg['size'])})"
            state = FILE_STATES[msg["status"]]
            if msg["status"] == "offered" and not msg["out"]:
                state = "/accept or /cancel"
        tail = self.term.paint("2", f"  {state}") if state else ""
        self.term.show(f"{self.term.paint('2', when)} "
                       f"{self.term.paint('1;32' if msg['out'] else '1;35', who)}{place}: {body}{tail}")

    def on_event(self, kind, data):
        cid = data.get("cid")
        if kind == "message" and not data["msg"]["out"]:
            self.show_message(cid, data["msg"])
            if cid == self.current:
                self.engine.mark_read(cid)
            elif self.current:
                self.info(f"  (another chat: /open {self.engine.name_of(cid)})")
        elif kind == "update" and data["msg"]["kind"] == "file":
            msg = data["msg"]
            if self.reported.get(msg["id"]) != msg["status"]:
                self.reported[msg["id"]] = msg["status"]
                where = f" -> {msg['path']}" if msg["status"] == "done" and not msg["out"] else ""
                self.info(f"* {msg['name']}: {FILE_STATES[msg['status']]}{where}")
        elif kind == "paired":
            self.info(f"* Connected with {data['name']}. Everything is encrypted.")
            if data["clash"]:
                self.error(f"You already have a contact called {data['name']} with a different key. "
                           "Compare safety codes (/code) before trusting this one.")
            if not self.current:
                self.current = cid
        elif kind == "typing":
            if data["on"] and cid == self.current and cid not in self.typing:
                self.typing.add(cid)
                self.info(f"  {self.engine.name_of(cid)} is typing...")
            elif not data["on"]:
                self.typing.discard(cid)
        elif kind == "error":
            self.error(data["text"])

    # ---- commands ----
    def find(self, text):
        contacts = self.engine.contacts()
        if text.isdigit() and 1 <= int(text) <= len(contacts):
            return contacts[int(text) - 1]["id"]
        hits = [c["id"] for c in contacts if c["name"].casefold() == text.casefold()] or \
               [c["id"] for c in contacts if text and c["name"].casefold().startswith(text.casefold())]
        if len(hits) == 1:
            return hits[0]
        raise ValueError("Several chats match, use the number from /chats" if hits
                         else "No such chat, see /chats")

    def need_chat(self):
        if self.current not in self.engine.profile.contacts:
            self.current = None
            raise ValueError("Open a chat first: /open NAME. New here? Try /invite or /add CODE")
        return self.current

    def files(self, usable=None):
        return [m for m in self.engine.messages(self.need_chat()) if m["kind"] == "file"
                and (usable is None or usable(m))]

    def pick_file(self, arg, usable):
        if arg:
            files = self.files()
            if not arg.isdigit() or not 1 <= int(arg) <= len(files):
                raise ValueError("No such file, see /files")
            return files[int(arg) - 1]
        files = self.files(usable)
        if not files:
            raise ValueError("There is no file to do that with")
        return files[-1]

    def run_command(self, line):
        cmd, _, arg = line[1:].partition(" ")
        cmd, arg = cmd.lower().replace("-", "_"), arg.strip()
        method = getattr(self, "do_" + cmd, None)
        if not method:
            raise ValueError(f"Unknown command /{cmd}. See /help")
        return method(arg)

    def do_help(self, _):
        self.term.show(HELP)

    def do_quit(self, _):
        return True

    do_exit = do_q = do_quit

    def do_invite(self, _):
        self.info("Send this code to your friend over something you trust:\n")
        self.term.show(self.engine.create_invite())
        self.info("\nIt works once, within 24 hours, while this app is open.")

    def do_add(self, code):
        if not code:
            code = self.term.ask("Invite code: ")
        self.info("Connecting...")
        self.open_chat(self.engine.accept_invite(code))

    def do_chats(self, _):
        contacts = self.engine.contacts()
        if not contacts:
            self.info("No chats yet. Use /invite, or /add CODE.")
        for i, c in enumerate(contacts, 1):
            dot = self.term.paint("32", "online ") if c["online"] else self.term.paint("2", "offline")
            self.term.show(f"  {i}. {dot} {c['name']}{' (verified)' if c['verified'] else ''}"
                           f"{self.term.paint('1;33', '  %d new' % c['unread']) if c['unread'] else ''}")

    do_contacts = do_chats

    def open_chat(self, cid):
        self.current = cid
        state = "online" if self.engine.online(cid) else \
            "offline, messages will be delivered when they are back"
        self.info(f"--- {self.engine.name_of(cid)} ({state}) ---")
        self.do_history("15")
        self.engine.mark_read(cid)

    def do_open(self, arg):
        self.open_chat(self.find(arg))

    def do_close(self, _):
        self.current = None

    def do_history(self, arg):
        count = int(arg) if arg.isdigit() and int(arg) else 50
        for msg in self.engine.messages(self.need_chat())[-count:]:
            self.show_message(self.current, msg)

    def do_send(self, arg):
        arg = arg.strip("\"'")
        self.engine.send_file(self.need_chat(), Path(arg).expanduser())
        self.info("* Offered. It is sent once your friend accepts.")

    def do_files(self, _):
        for i, m in enumerate(self.files(), 1):
            done = f" {100 * m['done'] // max(m['size'], 1)}%" if m["status"] in (
                "sending", "receiving") else ""
            self.term.show(f"  {i}. {'to' if m['out'] else 'from'} friend: {m['name']} "
                           f"({size_text(m['size'])}) {FILE_STATES[m['status']]}{done}")

    def do_accept(self, arg):
        msg = self.pick_file(arg, lambda m: not m["out"] and m["status"] == "offered")
        self.engine.accept_file(self.current, msg["id"])

    def do_cancel(self, arg):
        msg = self.pick_file(arg, lambda m: m["status"] not in ("done", "failed", "cancelled"))
        self.engine.cancel_file(self.current, msg["id"])

    def do_code(self, _):
        self.info(f"Safety code: {self.engine.safety_code(self.need_chat())}")
        self.info("Compare it with your friend, for example in a call. If it is the same, /verify")

    def do_verify(self, _):
        self.engine.set_verified(self.need_chat(), True)
        self.info(f"{self.engine.name_of(self.current)} is verified.")

    def do_rename(self, arg):
        self.engine.rename(self.need_chat(), arg)
        self.info(f"Now called {self.engine.name_of(self.current)}.")

    def do_remove(self, _):
        name = self.engine.name_of(self.need_chat())
        if self.term.ask(f"Delete {name} and all messages? (yes/no) ").strip().lower() == "yes":
            self.engine.remove_contact(self.current)
            self.current = None
            self.info(f"{name} was removed.")

    def do_name(self, arg):
        if arg:
            self.engine.set_name(arg)
        self.info(f"Your name is {self.engine.name}.")

    def do_history_on(self, _):
        self.engine.set_setting("history", True)
        self.info("Messages are now saved on this PC, encrypted.")

    def do_history_off(self, _):
        self.engine.set_setting("history", False)
        self.info("Saved messages were erased. New ones are kept only while the app is open.")

    def do_password(self, _):
        self.engine.profile.set_password(new_password())
        self.info("Profile password changed.")

    # ---- main loop ----
    def run(self):
        self.engine.start()
        self.info(f"{APP_NAME} {VERSION}. Hello {self.engine.name}, listening on port "
                  f"{self.engine.port}. Type /help for commands.")
        self.do_chats("")
        try:
            while True:
                name = self.engine.name_of(self.current) if self.current else ""
                try:
                    line = self.term.ask(f"{name}> ").strip()
                    if line.startswith("/"):
                        if self.run_command(line):
                            break
                    elif line:
                        self.engine.send_text(self.need_chat(), line)
                except (ValueError, OSError) as e:
                    self.error(e)
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            self.engine.stop()


def new_password() -> str:
    while True:
        first = getpass.getpass("New profile password (empty for none): ")
        if not first or first == getpass.getpass("Repeat it: "):
            return first
        print("They are different, try again.")


def open_profile(folder: Path) -> Profile:
    if not Profile.exists(folder):
        print(f"Welcome to {APP_NAME}! Let's set up your profile.\n")
        name = ""
        while not name:
            name = input("Your name, as friends will see it: ").strip()
        print("\nA password protects your keys and messages if someone uses this PC.")
        password = new_password()
        keep = input("Keep encrypted message history on this PC? (y/N) ").strip().lower()
        return Profile.create(folder, name, password, keep in ("y", "yes"))
    if not Profile.has_password(folder):
        return Profile.open(folder)
    for left in (2, 1, 0):
        try:
            return Profile.open(folder, getpass.getpass("Profile password: "))
        except WrongPassword:
            print(f"Wrong password, {left} tries left.")
    sys.exit(1)


def read_text(path: str | None, prompt: str, until: str | None = None) -> str:
    if path:
        return Path(path).read_text(encoding="utf-8")
    if not sys.stdin.isatty():
        return sys.stdin.read()
    print(prompt, file=sys.stderr)
    lines = []
    while True:
        try:
            lines.append(input())
        except EOFError:
            break
        if until and until in lines[-1]:
            break
    return "\n".join(lines)


def write_text(path: str | None, text: str):
    if path:
        Path(path).write_text(text, encoding="utf-8")
        print(f"Saved to {path}", file=sys.stderr)
    else:
        print(text)


def run_encrypt(profile: Profile, args):
    if args.password:
        text = read_text(args.input, "Type your message, finish with Ctrl+D (Windows: Ctrl+Z, Enter):")
        password = getpass.getpass("Password (empty to generate one): ")
        if not password:
            password = generate_password()
            print(f"Password: {password}", file=sys.stderr)
        return write_text(args.output, seal_password(password, text))
    if not args.to:
        raise ValueError("Use --to NAME, --to PUBLIC_KEY or --password")
    if args.to.startswith("SEK2-"):
        public = decode_key(args.to)
    else:
        hits = [cid for cid, c in profile.contacts.items()
                if args.to.casefold() in (c["name"].casefold(), c.get("alias", "").casefold())]
        if len(hits) != 1:
            raise ValueError(f"{len(hits) or 'No'} contacts are called {args.to}")
        public = b64d(hits[0])
    text = read_text(args.input, "Type your message, finish with Ctrl+D (Windows: Ctrl+Z, Enter):")
    write_text(args.output, seal_for(profile.identity, public, text))


def run_decrypt(profile: Profile, args):
    text = read_text(args.input, "Paste the sealed message:", END)
    password = getpass.getpass("Password: ") if needs_password(text) else ""
    opened = open_sealed(profile.identity, text, password)
    if opened.sender:
        contact = profile.contacts.get(b64e(opened.sender))
        who = (contact.get("alias") or contact["name"]) if contact else \
            "yourself" if opened.sender == profile.identity.public else \
            f"someone who is not in your contacts: {encode_key(opened.sender)}"
        print(f"Signed by {who}", file=sys.stderr)
    write_text(args.output, opened.text)


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", type=Path, default=default_dir(), help="profile folder")
    sub = parser.add_subparsers(dest="command", metavar="")
    sub.add_parser("key")
    enc, dec = sub.add_parser("encrypt"), sub.add_parser("decrypt")
    enc.add_argument("--to", help="contact name or public key")
    enc.add_argument("--password", action="store_true", help="lock with a password instead")
    for p in (enc, dec):
        p.add_argument("-i", "--input", help="read from a file")
        p.add_argument("-o", "--output", help="write to a file")
    args = parser.parse_args()
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")        # old Windows code pages lack emoji

    try:
        profile = open_profile(args.profile)
        if args.command is None:
            return ChatApp(profile).run()
        if args.command == "key":
            print(encode_key(profile.identity.public))
        elif args.command == "encrypt":
            run_encrypt(profile, args)
        else:
            run_decrypt(profile, args)
        profile.close()
    except (ValueError, OSError, ProfileBusy) as e:
        sys.exit(f"Error: {e}")
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nCancelled.")


if __name__ == "__main__":
    main()

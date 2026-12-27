"""Encrypted text you can send through anything: e-mail, Discord, a USB stick.

Two ways to lock it: for one person (their public key) or with a password.
"""
import secrets
import textwrap
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)

from .crypto import (ID_LEN, Identity, b64d, b64e, box_public, hkdf, raw_public,
                     scrypt_key, seal, unseal, verify)

BEGIN = "-----BEGIN SEALED MESSAGE-----"
END = "-----END SEALED MESSAGE-----"
_FOR_KEY, _FOR_PASSWORD = b"K", b"P"


@dataclass
class Opened:
    text: str
    sender: bytes | None       # public identity of whoever signed it, None for passwords


def _armor(raw: bytes) -> str:
    return "\n".join([BEGIN, *textwrap.wrap(b64e(raw), 64, break_on_hyphens=False), END])


def _dearmor(text: str) -> bytes:
    start, end = text.find(BEGIN), text.find(END)
    if start < 0 or end < start:
        raise ValueError("No sealed message found. Paste it with its BEGIN and END lines")
    try:
        raw = b64d(text[start + len(BEGIN):end])
    except ValueError:
        raw = b""
    if len(raw) < 45:
        raise ValueError("The message is damaged or incomplete")
    return raw


def seal_for(me: Identity, recipient: bytes, text: str) -> str:
    eph = X25519PrivateKey.generate()
    eph_pub = raw_public(eph)
    key = hkdf(eph.exchange(box_public(recipient)), eph_pub + recipient, b"sealed message")
    body = text.encode()
    signature = me.sign(b"sealed message" + eph_pub + recipient + body)
    return _armor(_FOR_KEY + eph_pub + seal(key, me.public + signature + body))


def seal_password(password: str, text: str) -> str:
    if not password:
        raise ValueError("Enter a password first")
    salt = secrets.token_bytes(16)
    return _armor(_FOR_PASSWORD + salt + seal(scrypt_key(password, salt), text.encode()))


def needs_password(text: str) -> bool:
    return _dearmor(text)[:1] == _FOR_PASSWORD


def open_sealed(me: Identity, text: str, password: str = "") -> Opened:
    raw = _dearmor(text)
    kind, raw = raw[:1], raw[1:]
    if kind == _FOR_PASSWORD:
        if not password:
            raise ValueError("This message needs a password")
        try:
            return Opened(unseal(scrypt_key(password, raw[:16]), raw[16:]).decode(), None)
        except InvalidTag:
            raise ValueError("Wrong password, or the message was changed") from None
    if kind != _FOR_KEY:
        raise ValueError("This message was made by an unknown version")
    try:
        eph_pub = raw[:32]
        shared = me.box_key.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        data = unseal(hkdf(shared, eph_pub + me.public, b"sealed message"), raw[32:])
        sender, signature, body = data[:ID_LEN], data[ID_LEN:ID_LEN + 64], data[ID_LEN + 64:]
        verify(sender, signature, b"sealed message" + eph_pub + me.public + body)
        return Opened(body.decode(), sender)
    except (InvalidTag, InvalidSignature, ValueError):
        raise ValueError("This message is not for you, or it was changed") from None

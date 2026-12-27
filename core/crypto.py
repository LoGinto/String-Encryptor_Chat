"""Keys, invites and small crypto helpers.

Only well-known primitives from the `cryptography` package are used:
X25519, Ed25519, HKDF-SHA256, HMAC-SHA256, AES-256-GCM and scrypt.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import unicodedata
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

ID_LEN = 64            # Ed25519 public key + X25519 public key
KEY_PREFIX = "SEK2-"
INVITE_PREFIX = "SEC2-"
SCRYPT_N = 2 ** 16     # about 64 MB of memory per guess


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(text: str) -> bytes:
    text = "".join(text.split())
    return base64.b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)


def hkdf(secret: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(hashes.SHA256(), length, salt, info).derive(secret)


def hmac256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def scrypt_key(password: str, salt: bytes) -> bytes:
    password = unicodedata.normalize("NFKC", password)
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=8, p=1).derive(password.encode())


def seal(key: bytes, data: bytes, aad: bytes = b"") -> bytes:
    """AES-256-GCM with a random nonce in front."""
    nonce = secrets.token_bytes(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def unseal(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    if len(blob) < 28:
        raise ValueError("Encrypted data is too short")
    return AESGCM(key).decrypt(blob[:12], blob[12:], aad)


def raw_public(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def raw_private(key) -> bytes:
    return key.private_bytes(serialization.Encoding.Raw,
                             serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())


class Identity:
    """A person's long-term keys. `public` (64 bytes) is who they are."""

    def __init__(self, seed: bytes | None = None):
        seed = seed or secrets.token_bytes(64)
        if len(seed) != 64:
            raise ValueError("Bad identity seed")
        self.seed = seed
        self.sign_key = Ed25519PrivateKey.from_private_bytes(seed[:32])
        self.box_key = X25519PrivateKey.from_private_bytes(seed[32:])
        self.public = raw_public(self.sign_key) + raw_public(self.box_key)

    def sign(self, data: bytes) -> bytes:
        return self.sign_key.sign(data)


def verify(public: bytes, signature: bytes, data: bytes) -> None:
    """Raises InvalidSignature when the signature is wrong."""
    Ed25519PublicKey.from_public_bytes(public[:32]).verify(signature, data)


def box_public(public: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(public[32:])


def encode_key(public: bytes) -> str:
    return KEY_PREFIX + b64e(public)


def decode_key(text: str) -> bytes:
    text = "".join(text.split())
    if not text.startswith(KEY_PREFIX):
        raise ValueError(f"A public key starts with {KEY_PREFIX}")
    try:
        public = b64d(text[len(KEY_PREFIX):])
    except ValueError:
        raise ValueError("This public key is damaged") from None
    if len(public) != ID_LEN:
        raise ValueError("This public key is incomplete")
    return public


def safety_code(a: bytes, b: bytes) -> str:
    """Same 30 digits on both sides. Different digits mean someone is in between."""
    digest = hashlib.sha512(b"sec-chat safety v2" + b"".join(sorted((a, b)))).digest()
    groups = [int.from_bytes(digest[i * 8:i * 8 + 8], "big") % 100_000 for i in range(6)]
    return " ".join(f"{g:05d}" for g in groups)


@dataclass
class Invite:
    """Everything a friend needs to connect and be sure it is really you."""
    secret: bytes
    public: bytes
    port: int
    hosts: list

    def encode(self) -> str:
        hosts = ",".join(self.hosts).encode()
        body = self.secret + self.public + struct.pack(">H", self.port) + hosts
        return INVITE_PREFIX + b64e(body + hashlib.sha256(body).digest()[:4])

    @classmethod
    def decode(cls, text: str) -> "Invite":
        text = "".join(text.split())
        if not text.startswith(INVITE_PREFIX):
            raise ValueError(f"An invite code starts with {INVITE_PREFIX}")
        try:
            raw = b64d(text[len(INVITE_PREFIX):])
        except ValueError:
            raw = b""
        body, check = raw[:-4], raw[-4:]
        if len(body) < 16 + ID_LEN + 3 or hashlib.sha256(body).digest()[:4] != check:
            raise ValueError("This invite code is incomplete. Copy the whole code again")
        port = struct.unpack(">H", body[80:82])[0]
        try:
            hosts = [h for h in body[82:].decode().split(",") if h][:8]
        except UnicodeDecodeError:
            raise ValueError("This invite code is damaged") from None
        if not port or not hosts:
            raise ValueError("This invite code has no address in it")
        return cls(body[:16], body[16:80], port, hosts)


_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def generate_password(groups: int = 5) -> str:
    """Easy to read out loud, about 99 bits by default."""
    return "-".join("".join(secrets.choice(_ALPHABET) for _ in range(4))
                    for _ in range(groups))


def password_strength(password: str) -> tuple:
    """Rough (score 0-4, label). A hint for people, not a guarantee."""
    if not password:
        return 0, ""
    pool = sum(size for size, test in (
        (26, str.islower), (26, str.isupper), (10, str.isdigit),
        (32, lambda c: not c.isalnum())) if any(test(c) for c in password)) or 26
    bits = min(len(password), len(set(password)) * 2) * (pool.bit_length() - 0.5)
    score = 1 if bits < 40 else 2 if bits < 60 else 3 if bits < 80 else 4
    return score, ("", "Weak", "Fair", "Good", "Strong")[score]

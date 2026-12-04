"""Security primitives: password hashing, session/flag HMAC digests, TOTP MFA, CSRF, and rate limiting."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from collections import defaultdict, deque
from typing import Deque

import bcrypt

from app.config import settings


def hash_password(password: str) -> str:
    pw_bytes = password.encode("utf-8")
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(pw_bytes, salt).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def hash_token(raw_token: str) -> str:
    """Hash opaque session/invite tokens with SHA-256 before storing in DB."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_opaque_token(n_bytes: int = 32) -> str:
    return secrets.token_urlsafe(n_bytes)


def compute_flag_digest(raw_flag: str) -> str:
    """Compute keyed HMAC-SHA256 digest of a flag using secret separate from DB."""
    key = settings.flag_hmac_secret.encode("utf-8")
    return hmac.new(key, raw_flag.strip().encode("utf-8"), hashlib.sha256).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _derive_subkey(purpose: str) -> bytes:
    return hmac.new(
        settings.secret_key.encode("utf-8"),
        purpose.encode("utf-8"),
        hashlib.sha256,
    ).digest()


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    blocks: list[bytes] = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(
            hmac.new(enc_key, nonce + struct.pack(">I", counter), hashlib.sha256).digest()
        )
        counter += 1
    return b"".join(blocks)[:length]


def encrypt_secret(plaintext: str) -> str:
    """Encrypt-then-MAC using HMAC-SHA256 keystream + HMAC-SHA256 authentication tag."""
    enc_key = _derive_subkey("mfa-enc")
    mac_key = _derive_subkey("mfa-mac")
    nonce = secrets.token_bytes(16)
    pt = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(pt))
    ct = bytes(a ^ b for a, b in zip(pt, stream))
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return base64.urlsafe_b64encode(nonce + ct + tag).decode("ascii")


def decrypt_secret(ciphertext: str) -> str:
    raw = base64.urlsafe_b64decode(ciphertext.encode("ascii"))
    if len(raw) < 48:
        raise ValueError("Invalid ciphertext.")
    nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    enc_key = _derive_subkey("mfa-enc")
    mac_key = _derive_subkey("mfa-mac")
    expected_tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Ciphertext authentication failed.")
    stream = _keystream(enc_key, nonce, len(ct))
    pt = bytes(a ^ b for a, b in zip(ct, stream))
    return pt.decode("utf-8")


def generate_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def totp_uri(secret_b32: str, email: str, issuer: str = "COOKIES CTF") -> str:
    return f"otpauth://totp/{issuer}:{email}?secret={secret_b32}&issuer={issuer}&digits=6&period=30"


def _hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    padded = secret_b32.upper() + "=" * ((8 - len(secret_b32) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1, now: int | None = None) -> bool:
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return False
    ts = int(time.time()) if now is None else now
    counter = ts // 30
    for delta in range(-window, window + 1):
        expected = _hotp(secret_b32, counter + delta)
        if hmac.compare_digest(cleaned, expected):
            return True
    return False


def current_totp(secret_b32: str, now: int | None = None) -> str:
    ts = int(time.time()) if now is None else now
    return _hotp(secret_b32, ts // 30)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory rate limiter for auth, submissions, and invites."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, Deque[float]] = defaultdict(deque)

    def check_and_record(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            dq = self._buckets[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= max_requests:
                retry_after = max(1, int(dq[0] + window_seconds - now) + 1)
                return False, retry_after
            dq.append(now)
            return True, 0

    def reset(self, prefix: str | None = None) -> None:
        with self._lock:
            if prefix is None:
                self._buckets.clear()
            else:
                for k in [k for k in self._buckets if k.startswith(prefix)]:
                    del self._buckets[k]


rate_limiter = SlidingWindowRateLimiter()

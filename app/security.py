"""Cryptographic primitives, sanitization, and safe MIME handling."""

from __future__ import annotations

import hashlib
import hmac
import mimetypes
import re
import secrets
from urllib.parse import quote

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")

# Active/scriptable content types must NEVER be served inline with their active MIME
# on the application origin, otherwise an uploaded file could execute JS (Stored XSS).
ACTIVE_UNSAFE_MIMES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/javascript",
        "text/javascript",
        "application/x-javascript",
        "application/xml",
        "text/xml",
    }
)


def normalize_email(raw_email: str) -> str:
    email = (raw_email or "").strip().lower()
    if not email or len(email) > 254 or not EMAIL_REGEX.match(email):
        raise ValueError("Invalid email address")
    return email


def validate_password_strength(password: str) -> str:
    if not isinstance(password, str) or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if len(password) > 128:
        raise ValueError("Password must be at most 128 characters long")
    return password


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return f"scrypt${n}${r}${p}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_hex, digest_hex = stored_hash.split("$")
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def generate_session_token() -> str:
    return secrets.token_urlsafe(32)


def generate_share_token() -> str:
    return secrets.token_urlsafe(24)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def sanitize_filename(raw_name: str | None) -> str:
    if not raw_name:
        return "document"
    # Strip any Windows or POSIX directory components
    base = raw_name.replace("\\", "/").split("/")[-1]
    # Remove control chars, null bytes, and header-breaking quotes
    cleaned = re.sub(r"[\x00-\x1f\x7f\"<>|?*:]", "", base).strip().lstrip(".")
    if not cleaned:
        return "document"
    return cleaned[:180]


def detect_mime_type(declared_mime: str | None, filename: str) -> str:
    guessed, _ = mimetypes.guess_type(filename)
    candidate = (declared_mime or "").split(";")[0].strip().lower()
    if not candidate or candidate == "application/octet-stream":
        candidate = (guessed or "application/octet-stream").lower()
    return candidate


def safe_inline_mime(stored_mime: str, filename: str) -> str:
    base_mime = (stored_mime or "").split(";")[0].strip().lower()
    if not base_mime:
        base_mime = detect_mime_type(None, filename)
    if base_mime in ACTIVE_UNSAFE_MIMES or base_mime.endswith("+xml"):
        return "text/plain; charset=utf-8"
    if base_mime.startswith("text/"):
        return f"{base_mime}; charset=utf-8"
    return base_mime


def build_content_disposition(disposition: str, filename: str) -> str:
    safe_name = sanitize_filename(filename)
    ascii_name = safe_name.encode("ascii", "ignore").decode("ascii") or "document"
    ascii_name = ascii_name.replace('"', "")
    utf8_name = quote(safe_name, safe="")
    return f'{disposition}; filename="{ascii_name}"; filename*=UTF-8\'\'{utf8_name}'

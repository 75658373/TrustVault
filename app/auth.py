"""Server-side authentication, session management, and origin checks."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from fastapi import HTTPException, Request, Response, status

from app.audit import append_audit_entry
from app.config import Settings
from app.db import Database, utc_now_iso
from app.security import (
    generate_session_token,
    hash_password,
    hash_token,
    normalize_email,
)

SESSION_COOKIE_NAME = "tv_session"


@dataclass(frozen=True)
class UserContext:
    id: str
    email: str
    display_name: str
    role: str
    session_id: str
    expires_at: str


def extract_client_meta(request: Request) -> tuple[str | None, str | None]:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        ip = forwarded_for.split(",")[0].strip()
    elif request.client:
        ip = request.client.host
    else:
        ip = None
    ua = request.headers.get("user-agent")
    return ip, ua


def is_same_origin_request(request: Request) -> bool:
    """Block cross-site browser requests while allowing non-browser API clients without Origin."""
    origin = request.headers.get("origin")
    if not origin:
        return True
    host = request.headers.get("host")
    if not host:
        return True
    parsed = urlparse(origin)
    return parsed.netloc.lower() == host.lower()


def set_session_cookie(
    response: Response,
    request: Request,
    settings: Settings,
    raw_token: str,
) -> None:
    is_https = (
        settings.secure_cookies
        or request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        samesite="lax",
        secure=is_https,
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/", samesite="lax")


def create_server_session(
    db: Database,
    settings: Settings,
    *,
    user: dict,
    action: str,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[str, dict]:
    raw_token = generate_session_token()
    token_hash = hash_token(raw_token)
    session_id = str(uuid.uuid4())
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.isoformat()
    expires_iso = (now_dt + timedelta(hours=settings.session_ttl_hours)).isoformat()

    with db.transaction(lock_audit=True) as cur:
        cur.execute(
            """
            INSERT INTO sessions (id, token_hash, user_id, created_at, expires_at, revoked_at, ip_address, user_agent)
            VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (session_id, token_hash, user["id"], now_iso, expires_iso, ip_address, (user_agent or "")[:250] or None),
        )
        append_audit_entry(
            cur,
            actor_id=user["id"],
            actor_email=user["email"],
            action=action,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    return raw_token, {
        "session_id": session_id,
        "expires_at": expires_iso,
    }


def resolve_authenticated_user(request: Request, db: Database) -> UserContext:
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")

    token_hash = hash_token(raw_token)
    row = db.query_one(
        """
        SELECT s.id AS session_id, s.expires_at, s.revoked_at,
               u.id AS user_id, u.email, u.display_name, u.role
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ?
        """,
        (token_hash,),
    )
    if not row or row["revoked_at"] is not None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or revoked session")

    now_iso = utc_now_iso()
    if str(row["expires_at"]) <= now_iso:
        db.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now_iso, row["session_id"]))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired")

    return UserContext(
        id=str(row["user_id"]),
        email=str(row["email"]),
        display_name=str(row["display_name"]),
        role=str(row["role"]),
        session_id=str(row["session_id"]),
        expires_at=str(row["expires_at"]),
    )


def ensure_seeded_admin(db: Database, settings: Settings) -> None:
    if not settings.admin_email or not settings.admin_password:
        return
    email = normalize_email(settings.admin_email)
    existing = db.query_one("SELECT id FROM users WHERE email = ?", (email,))
    if existing:
        return
    admin_id = str(uuid.uuid4())
    pw_hash = hash_password(settings.admin_password)
    with db.transaction(lock_audit=True) as cur:
        cur.execute(
            """
            INSERT INTO users (id, email, display_name, password_hash, role, created_at)
            VALUES (?, ?, ?, ?, 'admin', ?)
            """,
            (admin_id, email, settings.admin_name.strip() or "Security Admin", pw_hash, utc_now_iso()),
        )
        append_audit_entry(
            cur,
            actor_id=admin_id,
            actor_email=email,
            action="signup",
        )

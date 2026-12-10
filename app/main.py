"""TrustVault FastAPI application and server-side access enforcement."""

from __future__ import annotations

import hashlib
import os
import tempfile
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Iterator

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.audit import VALID_ACTIONS, append_audit_entry, verify_audit_chain
from app.auth import (
    UserContext,
    clear_session_cookie,
    create_server_session,
    ensure_seeded_admin,
    extract_client_meta,
    is_same_origin_request,
    resolve_authenticated_user,
    set_session_cookie,
)
from app.config import BASE_DIR, Settings, get_settings
from app.db import Database, utc_now_iso
from app.security import (
    build_content_disposition,
    detect_mime_type,
    generate_share_token,
    hash_password,
    normalize_email,
    safe_inline_mime,
    sanitize_filename,
    validate_password_strength,
    verify_password,
)

STATIC_DIR = BASE_DIR / "static"

# Precomputed dummy scrypt hash so unknown-email login takes comparable time to known-email login.
_DUMMY_PASSWORD_HASH = hash_password("trustvault-timing-padding-secret")


class SignupRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)
    display_name: str = Field(..., min_length=1, max_length=100)


class LoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class ShareRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    permission: str = Field(..., pattern="^(view|download)$")


class RevokeRequest(BaseModel):
    user_id: str | None = None
    email: str | None = None


def _file_chunk_iterator(path: Path, chunk_size: int = 65536) -> Iterator[bytes]:
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            yield chunk


def _no_cache_headers() -> dict[str, str]:
    return {
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "Expires": "0",
        "X-Content-Type-Options": "nosniff",
    }


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    settings = custom_settings or get_settings()
    db = Database(settings)
    db.migrate()
    ensure_seeded_admin(db, settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        db.migrate()
        ensure_seeded_admin(db, settings)
        yield

    app = FastAPI(
        title="TrustVault",
        description="Zero-trust document sharing with immediate revocation and tamper-evident audit trails.",
        version="1.0.0",
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.db = db

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not is_same_origin_request(request):
            return JSONResponse(
                status_code=status.HTTP_403_FORBIDDEN,
                content={"detail": "Cross-origin state-changing request rejected"},
            )
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    def current_user_dep(request: Request) -> UserContext:
        return resolve_authenticated_user(request, db)

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------
    @app.get("/api/health")
    def health_check():
        chain = verify_audit_chain(db)
        return {
            "status": "ok",
            "backend": db.backend,
            "audit_chain_valid": chain["valid"],
            "audit_entries": chain["total_entries"],
        }

    # ------------------------------------------------------------------
    # Authentication (Accounts & Server-Side Sessions)
    # ------------------------------------------------------------------
    @app.post("/api/auth/signup", status_code=status.HTTP_201_CREATED)
    def signup(payload: SignupRequest, request: Request, response: Response):
        try:
            email = normalize_email(payload.email)
            validate_password_strength(payload.password)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        display_name = payload.display_name.strip()
        if not display_name:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Display name is required")

        existing = db.query_one("SELECT id FROM users WHERE email = ?", (email,))
        if existing:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="An account with that email already exists")

        user_id = str(uuid.uuid4())
        pw_hash = hash_password(payload.password)
        created_at = utc_now_iso()
        ip, ua = extract_client_meta(request)

        # Always assign role='user' on signup; never trust client-supplied role.
        with db.transaction(lock_audit=True) as cur:
            cur.execute(
                """
                INSERT INTO users (id, email, display_name, password_hash, role, created_at)
                VALUES (?, ?, ?, ?, 'user', ?)
                """,
                (user_id, email, display_name[:100], pw_hash, created_at),
            )
            append_audit_entry(
                cur,
                actor_id=user_id,
                actor_email=email,
                action="signup",
                ip_address=ip,
                user_agent=ua,
            )

        user_dict = {
            "id": user_id,
            "email": email,
            "display_name": display_name[:100],
            "role": "user",
        }
        raw_token, session_meta = create_server_session(
            db, settings, user=user_dict, action="login", ip_address=ip, user_agent=ua
        )
        set_session_cookie(response, request, settings, raw_token)
        return {"user": user_dict, "session": session_meta}

    @app.post("/api/auth/login")
    def login(payload: LoginRequest, request: Request, response: Response):
        try:
            email = normalize_email(payload.email)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        user = db.query_one(
            "SELECT id, email, display_name, password_hash, role FROM users WHERE email = ?",
            (email,),
        )
        if not user:
            verify_password(payload.password, _DUMMY_PASSWORD_HASH)
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

        if not verify_password(payload.password, str(user["password_hash"])):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

        ip, ua = extract_client_meta(request)
        user_dict = {
            "id": str(user["id"]),
            "email": str(user["email"]),
            "display_name": str(user["display_name"]),
            "role": str(user["role"]),
        }
        raw_token, session_meta = create_server_session(
            db, settings, user=user_dict, action="login", ip_address=ip, user_agent=ua
        )
        set_session_cookie(response, request, settings, raw_token)
        return {"user": user_dict, "session": session_meta}

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response, user: UserContext = Depends(current_user_dep)):
        ip, ua = extract_client_meta(request)
        now_iso = utc_now_iso()
        with db.transaction(lock_audit=True) as cur:
            cur.execute("UPDATE sessions SET revoked_at = ? WHERE id = ?", (now_iso, user.session_id))
            append_audit_entry(
                cur,
                actor_id=user.id,
                actor_email=user.email,
                action="logout",
                ip_address=ip,
                user_agent=ua,
            )
        clear_session_cookie(response)
        return {"logged_out": True}

    @app.get("/api/auth/me")
    def me(user: UserContext = Depends(current_user_dep)):
        return {
            "user": {
                "id": user.id,
                "email": user.email,
                "display_name": user.display_name,
                "role": user.role,
            },
            "session": {
                "session_id": user.session_id,
                "expires_at": user.expires_at,
            },
        }

    # ------------------------------------------------------------------
    # Document Authorization Helpers
    # ------------------------------------------------------------------
    def _get_active_document(doc_id: str) -> dict[str, Any]:
        doc = db.query_one(
            """
            SELECT d.*, u.email AS owner_email, u.display_name AS owner_name
            FROM documents d
            JOIN users u ON u.id = d.owner_id
            WHERE d.id = ? AND d.deleted_at IS NULL
            """,
            (doc_id,),
        )
        if not doc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
        return doc

    def _authorize_document_access(
        doc: dict[str, Any],
        user: UserContext,
        *,
        require_download: bool = False,
        require_owner: bool = False,
    ) -> str:
        is_owner = str(doc["owner_id"]) == user.id
        is_admin = user.role == "admin"

        if require_owner:
            if not (is_owner or is_admin):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Only the document owner or an admin can perform this action",
                )
            return "owner" if is_owner else "admin"

        if is_owner:
            return "owner"
        if is_admin:
            return "admin"

        share = db.query_one(
            """
            SELECT id, permission
            FROM shares
            WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
            """,
            (doc["id"], user.id),
        )
        if not share:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied")

        perm = str(share["permission"])
        if require_download and perm != "download":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Download not permitted: your access level is view-only",
            )
        return perm

    def _stream_document_file(
        *,
        doc: dict[str, Any],
        user: UserContext,
        mode: str,
        access_level: str,
        request: Request,
    ) -> StreamingResponse:
        blob_path = (settings.storage_dir / str(doc["storage_key"])).resolve()
        if not str(blob_path).startswith(str(settings.storage_dir)) or not blob_path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document file payload missing")

        ip, ua = extract_client_meta(request)
        with db.transaction(lock_audit=True) as cur:
            append_audit_entry(
                cur,
                actor_id=user.id,
                actor_email=user.email,
                action=mode,
                document_id=str(doc["id"]),
                document_title=str(doc["title"]),
                permission=access_level,
                ip_address=ip,
                user_agent=ua,
            )

        headers = _no_cache_headers()
        headers["X-TrustVault-Access"] = access_level
        if mode == "view":
            media_type = safe_inline_mime(str(doc["mime_type"]), str(doc["original_filename"]))
            headers["Content-Disposition"] = build_content_disposition("inline", str(doc["original_filename"]))
        else:
            media_type = str(doc["mime_type"]) or "application/octet-stream"
            headers["Content-Disposition"] = build_content_disposition("attachment", str(doc["original_filename"]))
            headers["Content-Length"] = str(doc["size_bytes"])

        return StreamingResponse(
            _file_chunk_iterator(blob_path),
            media_type=media_type,
            headers=headers,
        )

    # ------------------------------------------------------------------
    # Documents (My Documents, Upload, View, Download, Delete)
    # ------------------------------------------------------------------
    @app.get("/api/documents")
    def list_my_documents(user: UserContext = Depends(current_user_dep)):
        owned = db.query_all(
            """
            SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes,
                   d.sha256_hex, d.created_at,
                   (
                       SELECT COUNT(*) FROM shares s
                       WHERE s.document_id = d.id AND s.revoked_at IS NULL
                   ) AS active_share_count
            FROM documents d
            WHERE d.owner_id = ? AND d.deleted_at IS NULL
            ORDER BY d.created_at DESC
            """,
            (user.id,),
        )

        shared_with_me = db.query_all(
            """
            SELECT d.id, d.title, d.original_filename, d.mime_type, d.size_bytes,
                   d.sha256_hex, d.created_at,
                   u.email AS owner_email, u.display_name AS owner_name,
                   s.permission AS my_permission, s.share_token, s.created_at AS shared_at
            FROM shares s
            JOIN documents d ON d.id = s.document_id
            JOIN users u ON u.id = d.owner_id
            WHERE s.user_id = ? AND s.revoked_at IS NULL AND d.deleted_at IS NULL
            ORDER BY s.created_at DESC
            """,
            (user.id,),
        )
        return {"owned": owned, "shared_with_me": shared_with_me}

    @app.post("/api/documents", status_code=status.HTTP_201_CREATED)
    async def upload_document(
        request: Request,
        file: UploadFile = File(...),
        title: str | None = Form(None),
        user: UserContext = Depends(current_user_dep),
    ):
        safe_name = sanitize_filename(file.filename)
        doc_title = (title or "").strip() or safe_name
        doc_title = doc_title[:160]
        detected_mime = detect_mime_type(file.content_type, safe_name)

        doc_id = str(uuid.uuid4())
        storage_key = f"{uuid.uuid4().hex}.bin"
        dest_path = (settings.storage_dir / storage_key).resolve()
        if not str(dest_path).startswith(str(settings.storage_dir)):
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid storage destination")

        total_bytes = 0
        hasher = hashlib.sha256()
        fd, tmp_name = tempfile.mkstemp(prefix="tv_up_", dir=str(settings.storage_dir))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as out_fh:
                while True:
                    chunk = await file.read(65536)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > settings.max_upload_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                            detail=f"File exceeds maximum allowed size ({settings.max_upload_bytes // (1024 * 1024)} MB)",
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)

            if total_bytes == 0:
                raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot upload an empty file")

            os.replace(tmp_path, dest_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            if dest_path.exists():
                dest_path.unlink(missing_ok=True)
            raise
        finally:
            await file.close()

        sha256_hex = hasher.hexdigest()
        created_at = utc_now_iso()
        ip, ua = extract_client_meta(request)

        try:
            with db.transaction(lock_audit=True) as cur:
                cur.execute(
                    """
                    INSERT INTO documents (
                        id, owner_id, title, original_filename, mime_type,
                        size_bytes, sha256_hex, storage_key, created_at, deleted_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        doc_id,
                        user.id,
                        doc_title,
                        safe_name,
                        detected_mime,
                        total_bytes,
                        sha256_hex,
                        storage_key,
                        created_at,
                    ),
                )
                append_audit_entry(
                    cur,
                    actor_id=user.id,
                    actor_email=user.email,
                    action="upload",
                    document_id=doc_id,
                    document_title=doc_title,
                    ip_address=ip,
                    user_agent=ua,
                )
        except Exception:
            dest_path.unlink(missing_ok=True)
            raise

        return {
            "id": doc_id,
            "title": doc_title,
            "original_filename": safe_name,
            "mime_type": detected_mime,
            "size_bytes": total_bytes,
            "sha256_hex": sha256_hex,
            "created_at": created_at,
            "owner_id": user.id,
            "private_by_default": True,
        }

    @app.get("/api/documents/{doc_id}")
    def get_document_metadata(doc_id: str, user: UserContext = Depends(current_user_dep)):
        doc = _get_active_document(doc_id)
        access_level = _authorize_document_access(doc, user)
        return {
            "id": doc["id"],
            "title": doc["title"],
            "original_filename": doc["original_filename"],
            "mime_type": doc["mime_type"],
            "size_bytes": doc["size_bytes"],
            "sha256_hex": doc["sha256_hex"],
            "created_at": doc["created_at"],
            "owner_id": doc["owner_id"],
            "owner_email": doc["owner_email"],
            "owner_name": doc["owner_name"],
            "access_level": access_level,
        }

    @app.get("/api/documents/{doc_id}/view")
    def view_document(doc_id: str, request: Request, user: UserContext = Depends(current_user_dep)):
        doc = _get_active_document(doc_id)
        access_level = _authorize_document_access(doc, user, require_download=False)
        return _stream_document_file(doc=doc, user=user, mode="view", access_level=access_level, request=request)

    @app.get("/api/documents/{doc_id}/download")
    def download_document(doc_id: str, request: Request, user: UserContext = Depends(current_user_dep)):
        doc = _get_active_document(doc_id)
        access_level = _authorize_document_access(doc, user, require_download=True)
        return _stream_document_file(doc=doc, user=user, mode="download", access_level=access_level, request=request)

    @app.delete("/api/documents/{doc_id}")
    def delete_document(doc_id: str, request: Request, user: UserContext = Depends(current_user_dep)):
        doc = _get_active_document(doc_id)
        _authorize_document_access(doc, user, require_owner=True)

        now_iso = utc_now_iso()
        ip, ua = extract_client_meta(request)
        with db.transaction(lock_audit=True) as cur:
            cur.execute(
                "UPDATE shares SET revoked_at = ?, revoked_by = ? WHERE document_id = ? AND revoked_at IS NULL",
                (now_iso, user.id, doc_id),
            )
            cur.execute("UPDATE documents SET deleted_at = ? WHERE id = ?", (now_iso, doc_id))
            append_audit_entry(
                cur,
                actor_id=user.id,
                actor_email=user.email,
                action="delete",
                document_id=doc_id,
                document_title=str(doc["title"]),
                ip_address=ip,
                user_agent=ua,
            )

        blob_path = (settings.storage_dir / str(doc["storage_key"])).resolve()
        if str(blob_path).startswith(str(settings.storage_dir)):
            blob_path.unlink(missing_ok=True)

        return {"deleted": True, "id": doc_id}

    # ------------------------------------------------------------------
    # Sharing & Immediate Revocation (Owners / Admins Only)
    # ------------------------------------------------------------------
    @app.get("/api/documents/{doc_id}/shares")
    def list_document_shares(doc_id: str, user: UserContext = Depends(current_user_dep)):
        doc = _get_active_document(doc_id)
        _authorize_document_access(doc, user, require_owner=True)

        shares = db.query_all(
            """
            SELECT s.id, s.document_id, s.user_id, u.email AS user_email, u.display_name AS user_name,
                   s.permission,
                   CASE WHEN s.revoked_at IS NULL THEN s.share_token ELSE NULL END AS share_token,
                   s.created_at, s.revoked_at
            FROM shares s
            JOIN users u ON u.id = s.user_id
            WHERE s.document_id = ?
            ORDER BY CASE WHEN s.revoked_at IS NULL THEN 0 ELSE 1 END ASC, s.created_at DESC
            """,
            (doc_id,),
        )
        return {"document_id": doc_id, "shares": shares}

    @app.post("/api/documents/{doc_id}/shares", status_code=status.HTTP_201_CREATED)
    def share_document(
        doc_id: str,
        payload: ShareRequest,
        request: Request,
        user: UserContext = Depends(current_user_dep),
    ):
        doc = _get_active_document(doc_id)
        _authorize_document_access(doc, user, require_owner=True)

        try:
            target_email = normalize_email(payload.email)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

        target_user = db.query_one(
            "SELECT id, email, display_name FROM users WHERE email = ?",
            (target_email,),
        )
        if not target_user:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recipient user not found")

        if str(target_user["id"]) == str(doc["owner_id"]):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Document owner already has full access",
            )

        now_iso = utc_now_iso()
        share_id = str(uuid.uuid4())
        share_token = generate_share_token()
        ip, ua = extract_client_meta(request)

        with db.transaction(lock_audit=True) as cur:
            # Supersede any prior active grant for this recipient so token rotates immediately.
            cur.execute(
                """
                UPDATE shares
                SET revoked_at = ?, revoked_by = ?
                WHERE document_id = ? AND user_id = ? AND revoked_at IS NULL
                """,
                (now_iso, user.id, doc_id, target_user["id"]),
            )
            cur.execute(
                """
                INSERT INTO shares (
                    id, document_id, user_id, granted_by, permission, share_token, created_at, revoked_at, revoked_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL)
                """,
                (
                    share_id,
                    doc_id,
                    target_user["id"],
                    user.id,
                    payload.permission,
                    share_token,
                    now_iso,
                ),
            )
            append_audit_entry(
                cur,
                actor_id=user.id,
                actor_email=user.email,
                action="share",
                document_id=doc_id,
                document_title=str(doc["title"]),
                target_user_id=str(target_user["id"]),
                target_email=str(target_user["email"]),
                permission=payload.permission,
                ip_address=ip,
                user_agent=ua,
            )

        return {
            "id": share_id,
            "document_id": doc_id,
            "user_id": target_user["id"],
            "user_email": target_user["email"],
            "user_name": target_user["display_name"],
            "permission": payload.permission,
            "share_token": share_token,
            "share_url": f"/s/{share_token}",
            "created_at": now_iso,
        }

    def _revoke_share_for_user(
        *,
        doc: dict[str, Any],
        actor: UserContext,
        target_user_id: str,
        request: Request,
    ) -> dict[str, Any]:
        active = db.query_one(
            """
            SELECT s.id, s.user_id, s.permission, u.email AS target_email
            FROM shares s
            JOIN users u ON u.id = s.user_id
            WHERE s.document_id = ? AND s.user_id = ? AND s.revoked_at IS NULL
            """,
            (doc["id"], target_user_id),
        )
        if not active:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No active share found for this user")

        now_iso = utc_now_iso()
        ip, ua = extract_client_meta(request)
        with db.transaction(lock_audit=True) as cur:
            cur.execute(
                "UPDATE shares SET revoked_at = ?, revoked_by = ? WHERE id = ? AND revoked_at IS NULL",
                (now_iso, actor.id, active["id"]),
            )
            append_audit_entry(
                cur,
                actor_id=actor.id,
                actor_email=actor.email,
                action="revoke",
                document_id=str(doc["id"]),
                document_title=str(doc["title"]),
                target_user_id=str(active["user_id"]),
                target_email=str(active["target_email"]),
                permission=str(active["permission"]),
                ip_address=ip,
                user_agent=ua,
            )

        return {
            "revoked": True,
            "document_id": doc["id"],
            "user_id": active["user_id"],
            "user_email": active["target_email"],
            "revoked_at": now_iso,
        }

    @app.delete("/api/documents/{doc_id}/shares/{target_user_id}")
    def revoke_share_by_id(
        doc_id: str,
        target_user_id: str,
        request: Request,
        user: UserContext = Depends(current_user_dep),
    ):
        doc = _get_active_document(doc_id)
        _authorize_document_access(doc, user, require_owner=True)
        return _revoke_share_for_user(doc=doc, actor=user, target_user_id=target_user_id, request=request)

    @app.post("/api/documents/{doc_id}/revoke")
    def revoke_share_post(
        doc_id: str,
        payload: RevokeRequest,
        request: Request,
        user: UserContext = Depends(current_user_dep),
    ):
        doc = _get_active_document(doc_id)
        _authorize_document_access(doc, user, require_owner=True)

        target_id = payload.user_id
        if not target_id and payload.email:
            email = normalize_email(payload.email)
            row = db.query_one("SELECT id FROM users WHERE email = ?", (email,))
            if not row:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
            target_id = str(row["id"])

        if not target_id:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="user_id or email is required")

        return _revoke_share_for_user(doc=doc, actor=user, target_user_id=target_id, request=request)

    # ------------------------------------------------------------------
    # Share-Link Routes (Immediate Revocation + Identity Bound)
    # ------------------------------------------------------------------
    def _resolve_active_share_token(token: str, user: UserContext, *, require_download: bool = False) -> tuple[dict[str, Any], str]:
        row = db.query_one(
            """
            SELECT s.id AS share_id, s.user_id AS recipient_id, s.permission, s.revoked_at, s.created_at AS shared_at,
                   d.*, u.email AS owner_email, u.display_name AS owner_name
            FROM shares s
            JOIN documents d ON d.id = s.document_id
            JOIN users u ON u.id = d.owner_id
            WHERE s.share_token = ?
            """,
            (token,),
        )
        if not row or row["revoked_at"] is not None or row["deleted_at"] is not None:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Share link is invalid or has been revoked")

        is_recipient = str(row["recipient_id"]) == user.id
        is_owner = str(row["owner_id"]) == user.id
        is_admin = user.role == "admin"

        if not (is_recipient or is_owner or is_admin):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="This share link belongs to another user")

        effective_perm = "owner" if is_owner else ("admin" if is_admin else str(row["permission"]))
        if require_download and effective_perm == "view":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Download not permitted: your share link is view-only",
            )
        return row, effective_perm

    @app.get("/api/share-links/{token}")
    def inspect_share_link(token: str, user: UserContext = Depends(current_user_dep)):
        doc, effective_perm = _resolve_active_share_token(token, user, require_download=False)
        return {
            "id": doc["id"],
            "title": doc["title"],
            "original_filename": doc["original_filename"],
            "mime_type": doc["mime_type"],
            "size_bytes": doc["size_bytes"],
            "sha256_hex": doc["sha256_hex"],
            "created_at": doc["created_at"],
            "owner_email": doc["owner_email"],
            "owner_name": doc["owner_name"],
            "access_level": effective_perm,
            "share_token": token,
        }

    @app.get("/api/share-links/{token}/view")
    def view_via_share_link(token: str, request: Request, user: UserContext = Depends(current_user_dep)):
        doc, effective_perm = _resolve_active_share_token(token, user, require_download=False)
        return _stream_document_file(doc=doc, user=user, mode="view", access_level=effective_perm, request=request)

    @app.get("/api/share-links/{token}/download")
    def download_via_share_link(token: str, request: Request, user: UserContext = Depends(current_user_dep)):
        doc, effective_perm = _resolve_active_share_token(token, user, require_download=True)
        return _stream_document_file(doc=doc, user=user, mode="download", access_level=effective_perm, request=request)

    # ------------------------------------------------------------------
    # Tamper-Evident Append-Only Audit Trail Routes
    # ------------------------------------------------------------------
    @app.get("/api/documents/{doc_id}/audit")
    def get_document_audit(doc_id: str, user: UserContext = Depends(current_user_dep)):
        doc = db.query_one("SELECT id, owner_id, title FROM documents WHERE id = ?", (doc_id,))
        if not doc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")

        if str(doc["owner_id"]) != user.id and user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the document owner or an admin can read this audit trail",
            )

        entries = db.query_all(
            """
            SELECT id, seq, actor_id, actor_email, action, document_id, document_title,
                   target_user_id, target_email, permission, ip_address, created_at,
                   prev_hash, entry_hash
            FROM audit_logs
            WHERE document_id = ?
            ORDER BY seq DESC
            """,
            (doc_id,),
        )
        return {"document_id": doc_id, "document_title": doc["title"], "entries": entries}

    @app.get("/api/audit")
    def list_audit_trail(
        action: str | None = Query(None),
        document_id: str | None = Query(None),
        limit: int = Query(200, ge=1, le=500),
        user: UserContext = Depends(current_user_dep),
    ):
        if action and action not in VALID_ACTIONS:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid audit action filter")

        clauses: list[str] = []
        params: list[Any] = []

        if user.role != "admin":
            clauses.append(
                """(
                    a.document_id IN (SELECT id FROM documents WHERE owner_id = ?)
                    OR (a.document_id IS NULL AND a.actor_id = ?)
                )"""
            )
            params.extend([user.id, user.id])

        if action:
            clauses.append("a.action = ?")
            params.append(action)

        if document_id:
            if user.role != "admin":
                doc_row = db.query_one("SELECT owner_id FROM documents WHERE id = ?", (document_id,))
                if not doc_row:
                    raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
                if str(doc_row["owner_id"]) != user.id:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Only the document owner or an admin can read this audit trail",
                    )
            clauses.append("a.document_id = ?")
            params.append(document_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(limit)

        entries = db.query_all(
            f"""
            SELECT a.id, a.seq, a.actor_id, a.actor_email, a.action,
                   a.document_id, a.document_title, a.target_user_id, a.target_email,
                   a.permission, a.ip_address, a.created_at, a.prev_hash, a.entry_hash
            FROM audit_logs a
            {where_sql}
            ORDER BY a.seq DESC
            LIMIT ?
            """,
            params,
        )
        return {"entries": entries}

    @app.get("/api/audit/verify")
    def verify_audit(user: UserContext = Depends(current_user_dep)):
        return verify_audit_chain(db)

    @app.api_route("/api/audit", methods=["PUT", "PATCH", "DELETE"])
    def reject_audit_collection_mutation():
        return JSONResponse(
            status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
            content={"detail": "Audit trail is append-only and immutable"},
        )

    @app.api_route("/api/audit/{entry_id}", methods=["PUT", "PATCH", "DELETE"])
    def reject_audit_entry_mutation(entry_id: str):
        return JSONResponse(
            status_code=status.HTTP_405_METHOD_NOT_ALLOWED,
            content={"detail": "Audit trail is append-only and immutable"},
        )

    # ------------------------------------------------------------------
    # Static Frontend Serving (Single-Origin SPA)
    # ------------------------------------------------------------------
    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    @app.get("/s/{token}", response_class=HTMLResponse)
    def serve_frontend():
        index_path = STATIC_DIR / "index.html"
        if not index_path.is_file():
            return HTMLResponse("<h1>TrustVault API</h1>", status_code=200)
        return FileResponse(index_path, media_type="text/html", headers=_no_cache_headers())

    return app


app = create_app()

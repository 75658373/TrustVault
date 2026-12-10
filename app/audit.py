"""Append-only, SHA-256 hash-chained audit trail engine."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from typing import Any

from app.db import Database, DbCursor, utc_now_iso

GENESIS_HASH = "0" * 64

VALID_ACTIONS = frozenset(
    {"signup", "login", "logout", "upload", "share", "revoke", "view", "download", "delete"}
)


def compute_entry_hash(
    *,
    prev_hash: str,
    seq: int,
    entry_id: str,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None,
    document_title: str | None,
    target_user_id: str | None,
    target_email: str | None,
    permission: str | None,
    created_at: str,
) -> str:
    payload = {
        "prev_hash": prev_hash,
        "seq": seq,
        "id": entry_id,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "document_id": document_id,
        "document_title": document_title,
        "target_user_id": target_user_id,
        "target_email": target_email,
        "permission": permission,
        "created_at": created_at,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def append_audit_entry(
    cur: DbCursor,
    *,
    actor_id: str | None,
    actor_email: str,
    action: str,
    document_id: str | None = None,
    document_title: str | None = None,
    target_user_id: str | None = None,
    target_email: str | None = None,
    permission: str | None = None,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    """Append a single tamper-evident entry. Caller MUST hold an audit write lock transaction."""
    if action not in VALID_ACTIONS:
        raise ValueError(f"Unsupported audit action: {action}")

    last = cur.query_one("SELECT seq, entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1")
    next_seq = int(last["seq"]) + 1 if last else 1
    prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH

    entry_id = str(uuid.uuid4())
    created_at = utc_now_iso()
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        seq=next_seq,
        entry_id=entry_id,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        document_id=document_id,
        document_title=document_title,
        target_user_id=target_user_id,
        target_email=target_email,
        permission=permission,
        created_at=created_at,
    )

    cur.execute(
        """
        INSERT INTO audit_logs (
            id, seq, actor_id, actor_email, action,
            document_id, document_title, target_user_id, target_email, permission,
            ip_address, user_agent, created_at, prev_hash, entry_hash
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            next_seq,
            actor_id,
            actor_email,
            action,
            document_id,
            document_title,
            target_user_id,
            target_email,
            permission,
            ip_address,
            (user_agent or "")[:250] or None,
            created_at,
            prev_hash,
            entry_hash,
        ),
    )

    return {
        "id": entry_id,
        "seq": next_seq,
        "actor_id": actor_id,
        "actor_email": actor_email,
        "action": action,
        "document_id": document_id,
        "document_title": document_title,
        "target_user_id": target_user_id,
        "target_email": target_email,
        "permission": permission,
        "ip_address": ip_address,
        "created_at": created_at,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
    }


def verify_audit_chain(db: Database) -> dict[str, Any]:
    """Verify monotonic sequencing and SHA-256 chain integrity across the entire audit log."""
    rows = db.query_all(
        """
        SELECT id, seq, actor_id, actor_email, action,
               document_id, document_title, target_user_id, target_email, permission,
               created_at, prev_hash, entry_hash
        FROM audit_logs
        ORDER BY seq ASC
        """
    )

    expected_seq = 1
    expected_prev = GENESIS_HASH
    head_hash = GENESIS_HASH

    for row in rows:
        seq = int(row["seq"])
        if seq != expected_seq:
            return {
                "valid": False,
                "total_entries": len(rows),
                "head_hash": head_hash,
                "broken_at_seq": seq,
                "reason": f"Sequence gap or mismatch: expected {expected_seq}, got {seq}",
                "verified_at": utc_now_iso(),
            }
        if not hmac.compare_digest(str(row["prev_hash"]), expected_prev):
            return {
                "valid": False,
                "total_entries": len(rows),
                "head_hash": head_hash,
                "broken_at_seq": seq,
                "reason": "Previous hash link mismatch",
                "verified_at": utc_now_iso(),
            }
        recomputed = compute_entry_hash(
            prev_hash=str(row["prev_hash"]),
            seq=seq,
            entry_id=str(row["id"]),
            actor_id=row["actor_id"],
            actor_email=str(row["actor_email"]),
            action=str(row["action"]),
            document_id=row["document_id"],
            document_title=row["document_title"],
            target_user_id=row["target_user_id"],
            target_email=row["target_email"],
            permission=row["permission"],
            created_at=str(row["created_at"]),
        )
        if not hmac.compare_digest(str(row["entry_hash"]), recomputed):
            return {
                "valid": False,
                "total_entries": len(rows),
                "head_hash": head_hash,
                "broken_at_seq": seq,
                "reason": "Entry hash mismatch (row payload was tampered)",
                "verified_at": utc_now_iso(),
            }
        expected_prev = str(row["entry_hash"])
        head_hash = expected_prev
        expected_seq += 1

    return {
        "valid": True,
        "total_entries": len(rows),
        "head_hash": head_hash,
        "broken_at_seq": None,
        "reason": None,
        "verified_at": utc_now_iso(),
    }

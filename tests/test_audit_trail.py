"""Audit trail completeness, tamper-evidence, and immutability tests (G5)."""

from __future__ import annotations

import sqlite3

import pytest

from app.audit import verify_audit_chain


def test_g5_every_action_writes_exact_one_entry_and_survives_document_deletion(vault_env):
    alice = vault_env["signup"]("alice@audit.test", "Password123!", "Alice")
    bob = vault_env["signup"]("bob@audit.test", "Password123!", "Bob")

    up = alice.client.post(
        "/api/documents",
        files={"file": ("contract.txt", b"signed-contract", "text/plain")},
        data={"title": "Vendor Contract"},
    )
    doc_id = up.json()["id"]

    # Share -> view (Bob) -> share upgrade -> download (Bob) -> revoke -> delete (Alice)
    assert alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@audit.test", "permission": "view"},
    ).status_code == 201
    assert bob.client.get(f"/api/documents/{doc_id}/view").status_code == 200
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403  # denied, not a success action
    assert alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@audit.test", "permission": "download"},
    ).status_code == 201
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 200
    assert alice.client.delete(f"/api/documents/{doc_id}/shares/{bob.user['id']}").status_code == 200
    assert alice.client.delete(f"/api/documents/{doc_id}").status_code == 200

    # Document audit trail still accessible to owner after delete, with exact expected sequence of actions
    audit_resp = alice.client.get(f"/api/documents/{doc_id}/audit")
    assert audit_resp.status_code == 200
    entries = sorted(audit_resp.json()["entries"], key=lambda e: e["seq"])
    actions = [e["action"] for e in entries]
    assert actions == ["upload", "share", "view", "share", "download", "revoke", "delete"]

    for e in entries:
        assert e["actor_id"]
        assert e["actor_email"]
        assert e["document_id"] == doc_id
        assert e["document_title"] == "Vendor Contract"
        assert e["created_at"]
        assert e["entry_hash"]

    # Bob cannot inspect Alice's document audit log via either route
    assert bob.client.get(f"/api/documents/{doc_id}/audit").status_code == 403
    assert bob.client.get(f"/api/audit?document_id={doc_id}").status_code == 403

    # Full chain verification passes
    verify_resp = alice.client.get("/api/audit/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True


def test_g5_audit_trail_is_immutable_in_api_and_database_and_detects_tampering(vault_env):
    alice = vault_env["signup"]("alice@tamper.test", "Password123!", "Alice")
    up = alice.client.post(
        "/api/documents",
        files={"file": ("ledger.txt", b"immutable", "text/plain")},
    )
    doc_id = up.json()["id"]
    entries = alice.client.get(f"/api/documents/{doc_id}/audit").json()["entries"]
    entry_id = entries[0]["id"]

    # HTTP mutation attempts must be rejected
    for method in ("put", "patch", "delete"):
        assert getattr(alice.client, method)("/api/audit").status_code == 405
        assert getattr(alice.client, method)(f"/api/audit/{entry_id}").status_code == 405

    # Database triggers must block direct SQL UPDATE or DELETE
    db = vault_env["db"]
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("UPDATE audit_logs SET action = 'login' WHERE id = ?", (entry_id,))

    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        db.execute("DELETE FROM audit_logs WHERE id = ?", (entry_id,))

    # Simulate out-of-band DBA tampering (dropping trigger and altering row) -> chain verifier detects it!
    with db.transaction(immediate=True) as cur:
        cur.execute("DROP TRIGGER trg_audit_logs_no_update")
        cur.execute("UPDATE audit_logs SET actor_email = 'forged@evil.test' WHERE id = ?", (entry_id,))

    result = verify_audit_chain(db)
    assert result["valid"] is False
    assert result["broken_at_seq"] == entries[0]["seq"]

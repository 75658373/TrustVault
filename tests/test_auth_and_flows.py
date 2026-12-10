"""End-to-end functional tests for TrustVault core workflows."""

from __future__ import annotations


def test_account_signup_login_logout_and_session_revocation(vault_env):
    alice = vault_env["signup"]("Alice@Example.com", "SecretPass123!", "Alice")
    assert alice.user["email"] == "alice@example.com"
    assert alice.user["role"] == "user"

    # Authenticated /me works
    me_resp = alice.client.get("/api/auth/me")
    assert me_resp.status_code == 200
    assert me_resp.json()["user"]["email"] == "alice@example.com"

    # Logout terminates session server-side even if old cookie is replayed
    old_cookie = alice.client.cookies.get("tv_session")
    assert old_cookie
    out_resp = alice.client.post("/api/auth/logout")
    assert out_resp.status_code == 200

    replay = vault_env["make_client"]()
    replay.cookies.set("tv_session", old_cookie)
    assert replay.get("/api/auth/me").status_code == 401

    # Wrong password rejected
    anon = vault_env["make_client"]()
    bad_login = anon.post("/api/auth/login", json={"email": "alice@example.com", "password": "wrong"})
    assert bad_login.status_code == 401

    # Case-insensitive email login succeeds
    rel = vault_env["login"]("ALICE@example.com", "SecretPass123!")
    assert rel.user["id"] == alice.user["id"]


def test_upload_share_access_revoke_and_my_documents_lifecycle(vault_env):
    alice = vault_env["signup"]("alice@corp.test", "Password123!", "Alice")
    bob = vault_env["signup"]("bob@corp.test", "Password123!", "Bob")

    # Upload private document
    up = alice.client.post(
        "/api/documents",
        files={"file": ("q4-board-deck.txt", b"Confidential Q4 numbers", "text/plain")},
        data={"title": "Q4 Board Memo"},
    )
    assert up.status_code == 201
    doc = up.json()
    assert doc["private_by_default"] is True
    doc_id = doc["id"]

    # Bob's "My Documents" is empty; Alice sees her upload
    assert len(alice.client.get("/api/documents").json()["owned"]) == 1
    bob_docs = bob.client.get("/api/documents").json()
    assert bob_docs["owned"] == []
    assert bob_docs["shared_with_me"] == []

    # Alice shares with Bob as view-only
    sh = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@corp.test", "permission": "view"},
    )
    assert sh.status_code == 201
    share_token_v1 = sh.json()["share_token"]

    bob_docs = bob.client.get("/api/documents").json()
    assert len(bob_docs["shared_with_me"]) == 1
    assert bob_docs["shared_with_me"][0]["my_permission"] == "view"

    # Bob can view inline, cannot download
    assert bob.client.get(f"/api/documents/{doc_id}/view").content == b"Confidential Q4 numbers"
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403

    # Alice upgrades Bob to download -> old share token rotates immediately
    sh2 = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@corp.test", "permission": "download"},
    )
    assert sh2.status_code == 201
    share_token_v2 = sh2.json()["share_token"]
    assert share_token_v2 != share_token_v1
    assert bob.client.get(f"/api/share-links/{share_token_v1}/view").status_code == 403

    dl = bob.client.get(f"/api/documents/{doc_id}/download")
    assert dl.status_code == 200
    assert dl.content == b"Confidential Q4 numbers"
    assert "attachment" in dl.headers["content-disposition"]

    # Alice revokes Bob's access
    rev = alice.client.delete(f"/api/documents/{doc_id}/shares/{bob.user['id']}")
    assert rev.status_code == 200

    # Immediately absent from Bob's shared list and blocked on every path
    assert bob.client.get("/api/documents").json()["shared_with_me"] == []
    assert bob.client.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.client.get(f"/api/share-links/{share_token_v2}/view").status_code == 403

    # Alice deletes the document -> blob removed from disk, owner list empty
    dele = alice.client.delete(f"/api/documents/{doc_id}")
    assert dele.status_code == 200
    assert alice.client.get("/api/documents").json()["owned"] == []
    assert list(vault_env["settings"].storage_dir.glob("*.bin")) == []

"""Security gate tests proving G1, G2, G3, G4 and common web/storage threats."""

from __future__ import annotations


def _upload_sample(user_session, filename="secret.txt", content=b"top-secret-payload", mime="text/plain"):
    resp = user_session.client.post(
        "/api/documents",
        files={"file": (filename, content, mime)},
    )
    assert resp.status_code == 201
    return resp.json()


def test_g1_unauthenticated_and_unauthorized_id_guessing_refused(vault_env):
    alice = vault_env["signup"]("alice@gate.test", "Password123!", "Alice")
    eve = vault_env["signup"]("eve@gate.test", "Password123!", "Eve")
    anon = vault_env["make_client"]()

    doc = _upload_sample(alice)
    doc_id = doc["id"]

    # Unauthenticated access refused on all document & audit routes
    for path in [
        "/api/documents",
        f"/api/documents/{doc_id}",
        f"/api/documents/{doc_id}/view",
        f"/api/documents/{doc_id}/download",
        f"/api/documents/{doc_id}/shares",
        f"/api/documents/{doc_id}/audit",
        "/api/audit",
        "/api/audit/verify",
    ]:
        assert anon.get(path).status_code == 401

    # Authenticated stranger (Eve) guessing Alice's document UUID is refused everywhere
    assert eve.client.get(f"/api/documents/{doc_id}").status_code == 403
    assert eve.client.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert eve.client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert eve.client.get(f"/api/documents/{doc_id}/shares").status_code == 403
    assert eve.client.get(f"/api/documents/{doc_id}/audit").status_code == 403
    assert (
        eve.client.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "eve@gate.test", "permission": "download"},
        ).status_code
        == 403
    )
    assert eve.client.delete(f"/api/documents/{doc_id}").status_code == 403


def test_g1_and_g2_share_token_is_identity_bound_and_terminates_immediately_on_revoke(vault_env):
    alice = vault_env["signup"]("alice@tok.test", "Password123!", "Alice")
    bob = vault_env["signup"]("bob@tok.test", "Password123!", "Bob")
    eve = vault_env["signup"]("eve@tok.test", "Password123!", "Eve")

    doc = _upload_sample(alice, content=b"salary-spreadsheet-data")
    doc_id = doc["id"]

    share_res = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@tok.test", "permission": "download"},
    )
    assert share_res.status_code == 201
    token = share_res.json()["share_token"]

    # Even while active, Eve cannot steal Bob's share link
    assert eve.client.get(f"/api/share-links/{token}").status_code == 403
    assert eve.client.get(f"/api/share-links/{token}/view").status_code == 403
    assert eve.client.get(f"/api/share-links/{token}/download").status_code == 403

    # Bob succeeds before revocation and receives strict no-store cache headers
    view_ok = bob.client.get(f"/api/share-links/{token}/view")
    assert view_ok.status_code == 200
    assert "no-store" in view_ok.headers["cache-control"]
    dl_ok = bob.client.get(f"/api/share-links/{token}/download")
    assert dl_ok.status_code == 200
    assert "no-store" in dl_ok.headers["cache-control"]

    # Owner revokes Bob via POST /revoke
    rev = alice.client.post(f"/api/documents/{doc_id}/revoke", json={"email": "bob@tok.test"})
    assert rev.status_code == 200

    # Every single path (ID + share token) immediately refuses Bob
    assert bob.client.get(f"/api/documents/{doc_id}").status_code == 403
    assert bob.client.get(f"/api/documents/{doc_id}/view").status_code == 403
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.client.get(f"/api/share-links/{token}").status_code == 403
    assert bob.client.get(f"/api/share-links/{token}/view").status_code == 403
    assert bob.client.get(f"/api/share-links/{token}/download").status_code == 403


def test_g3_view_only_cannot_download_and_g4_only_owner_or_admin_controls(vault_env):
    alice = vault_env["signup"]("alice@perm.test", "Password123!", "Alice")
    bob = vault_env["signup"]("bob@perm.test", "Password123!", "Bob")
    carol = vault_env["signup"]("carol@perm.test", "Password123!", "Carol")

    doc = _upload_sample(alice, content=b"board-minutes")
    doc_id = doc["id"]

    # Share view-only with Bob, download with Carol
    s_bob = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "bob@perm.test", "permission": "view"},
    )
    assert s_bob.status_code == 201
    bob_tok = s_bob.json()["share_token"]

    s_carol = alice.client.post(
        f"/api/documents/{doc_id}/shares",
        json={"email": "carol@perm.test", "permission": "download"},
    )
    assert s_carol.status_code == 201

    # G3: Bob (view) can view inline but CANNOT download via ID or share token
    v = bob.client.get(f"/api/documents/{doc_id}/view")
    assert v.status_code == 200
    assert "inline" in v.headers["content-disposition"]
    assert bob.client.get(f"/api/documents/{doc_id}/download").status_code == 403
    assert bob.client.get(f"/api/share-links/{bob_tok}/download").status_code == 403

    # G4: Even Carol (who has download permission!) CANNOT share, revoke, read shares/audit, or delete
    assert (
        carol.client.post(
            f"/api/documents/{doc_id}/shares",
            json={"email": "bob@perm.test", "permission": "download"},
        ).status_code
        == 403
    )
    assert carol.client.delete(f"/api/documents/{doc_id}/shares/{bob.user['id']}").status_code == 403
    assert carol.client.get(f"/api/documents/{doc_id}/shares").status_code == 403
    assert carol.client.get(f"/api/documents/{doc_id}/audit").status_code == 403
    assert carol.client.delete(f"/api/documents/{doc_id}").status_code == 403

    # Admin can inspect audit trail for governance
    admin = vault_env["login"]("admin@trustvault.test", "AdminPassword123!")
    assert admin.user["role"] == "admin"
    assert admin.client.get(f"/api/documents/{doc_id}/audit").status_code == 200


def test_privilege_escalation_xss_path_traversal_and_csrf_origin_defenses(vault_env):
    anon = vault_env["make_client"]()
    # Client attempting to self-assign role='admin' in signup payload is ignored
    res = anon.post(
        "/api/auth/signup",
        json={
            "email": "attacker@evil.test",
            "password": "Password123!",
            "display_name": "Attacker",
            "role": "admin",
        },
    )
    assert res.status_code == 201
    assert res.json()["user"]["role"] == "user"

    # Cross-origin browser request with mismatched Origin header is blocked
    cross = anon.post(
        "/api/documents",
        headers={"Origin": "https://evil-phish.example"},
        files={"file": ("x.txt", b"hello", "text/plain")},
    )
    assert cross.status_code == 403

    # Path traversal filename + active XSS HTML/SVG coerced safely on inline view
    html_up = anon.post(
        "/api/documents",
        files={"file": ("../../etc/passwd.html", b"<script>alert(1)</script>", "text/html")},
    )
    assert html_up.status_code == 201
    doc = html_up.json()
    assert doc["original_filename"] == "passwd.html"

    view_html = anon.get(f"/api/documents/{doc['id']}/view")
    assert view_html.status_code == 200
    assert view_html.headers["content-type"].startswith("text/plain")
    assert view_html.headers["x-content-type-options"] == "nosniff"

    # Uploaded blob cannot be fetched through /static/
    row = vault_env["db"].query_one("SELECT storage_key FROM documents WHERE id = ?", (doc["id"],))
    assert anon.get(f"/static/{row['storage_key']}").status_code == 404

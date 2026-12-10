(() => {
  "use strict";

  const state = {
    user: null,
    owned: [],
    sharedWithMe: [],
    activeTab: "docs",
    activeShareDocId: null,
    pendingShareToken: null,
  };

  // Detect /s/<token> deep-link if navigated directly
  const sharePathMatch = window.location.pathname.match(/^\/s\/([A-Za-z0-9_-]+)$/);
  if (sharePathMatch) {
    state.pendingShareToken = sharePathMatch[1];
  }

  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC";
    } catch {
      return String(iso);
    }
  }

  function toast(message, kind = "info") {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    $("toast-container").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      credentials: "include",
      ...options,
    });
    const contentType = res.headers.get("content-type") || "";
    const data = contentType.includes("application/json") ? await res.json() : null;
    if (!res.ok) {
      const msg = (data && data.detail) || `Request failed (${res.status})`;
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  // ------------------------------------------------------------------
  // Auth View & Session Bootstrap
  // ------------------------------------------------------------------
  function switchAuthTab(mode) {
    const isLogin = mode === "login";
    $("tab-login").classList.toggle("active", isLogin);
    $("tab-signup").classList.toggle("active", !isLogin);
    $("login-form").classList.toggle("hidden", !isLogin);
    $("signup-form").classList.toggle("hidden", isLogin);
  }

  async function bootstrap() {
    $("pending-share-banner").classList.toggle("hidden", !state.pendingShareToken);
    try {
      const me = await api("/api/auth/me");
      await enterAuthenticatedApp(me.user);
    } catch {
      showAuthGate();
    }
  }

  function showAuthGate() {
    state.user = null;
    $("auth-view").classList.remove("hidden");
    $("app-view").classList.add("hidden");
  }

  async function enterAuthenticatedApp(user) {
    state.user = user;
    $("user-display-name").textContent = user.display_name;
    $("user-email-badge").textContent = user.email;
    $("user-role-badge").textContent = user.role;
    $("auth-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");

    await Promise.all([refreshDocuments(), refreshChainBadge()]);

    if (state.pendingShareToken) {
      const token = state.pendingShareToken;
      state.pendingShareToken = null;
      window.history.replaceState({}, "", "/");
      await openShareTokenLink(token);
    }
  }

  // ------------------------------------------------------------------
  // Documents Rendering
  // ------------------------------------------------------------------
  async function refreshDocuments() {
    const data = await api("/api/documents");
    state.owned = data.owned || [];
    state.sharedWithMe = data.shared_with_me || [];
    renderOwnedDocuments();
    renderSharedDocuments();
  }

  function renderOwnedDocuments() {
    const container = $("owned-list");
    $("owned-count").textContent = String(state.owned.length);
    if (!state.owned.length) {
      container.innerHTML = `<div class="empty-state">No documents uploaded yet. Upload a confidential file above — it stays strictly private until you share it.</div>`;
      return;
    }

    container.innerHTML = state.owned
      .map((doc) => {
        const shareBadge =
          Number(doc.active_share_count) > 0
            ? `<span class="badge badge-cyan">${doc.active_share_count} active share${Number(doc.active_share_count) === 1 ? "" : "s"}</span>`
            : `<span class="badge badge-neutral">Private</span>`;
        return `
          <article class="doc-card">
            <div>
              <div class="doc-top">
                <h4 class="doc-title">${escapeHtml(doc.title)}</h4>
                ${shareBadge}
              </div>
              <div class="doc-meta">
                <span>File: <span class="mono">${escapeHtml(doc.original_filename)}</span> (${formatBytes(doc.size_bytes)})</span>
                <span>ID: <span class="mono">${escapeHtml(doc.id)}</span></span>
                <span>SHA-256: <span class="mono">${escapeHtml(String(doc.sha256_hex).slice(0, 16))}…</span></span>
                <span>Uploaded: ${escapeHtml(formatTime(doc.created_at))}</span>
              </div>
            </div>
            <div class="doc-actions">
              <button class="btn btn-ghost btn-sm" data-act="view-owned" data-id="${escapeHtml(doc.id)}">View</button>
              <button class="btn btn-emerald btn-sm" data-act="download-owned" data-id="${escapeHtml(doc.id)}">Download</button>
              <button class="btn btn-primary btn-sm" data-act="share" data-id="${escapeHtml(doc.id)}">Share &amp; Revoke</button>
              <button class="btn btn-ghost btn-sm" data-act="audit-doc" data-id="${escapeHtml(doc.id)}">Audit</button>
              <button class="btn btn-danger btn-sm" data-act="delete" data-id="${escapeHtml(doc.id)}">Delete</button>
            </div>
          </article>
        `;
      })
      .join("");
  }

  function renderSharedDocuments() {
    const container = $("shared-list");
    $("shared-count").textContent = String(state.sharedWithMe.length);
    if (!state.sharedWithMe.length) {
      container.innerHTML = `<div class="empty-state">No documents have been shared with your account.</div>`;
      return;
    }

    container.innerHTML = state.sharedWithMe
      .map((doc) => {
        const canDownload = doc.my_permission === "download";
        const permBadge = canDownload
          ? `<span class="badge badge-emerald">View + Download</span>`
          : `<span class="badge badge-amber">View Only</span>`;
        const dlControl = canDownload
          ? `<button class="btn btn-emerald btn-sm" data-act="download-shared" data-id="${escapeHtml(doc.id)}">Download</button>`
          : `<span class="badge badge-neutral">Download Disabled</span>`;

        return `
          <article class="doc-card">
            <div>
              <div class="doc-top">
                <h4 class="doc-title">${escapeHtml(doc.title)}</h4>
                ${permBadge}
              </div>
              <div class="doc-meta">
                <span>Owner: <strong>${escapeHtml(doc.owner_name)}</strong> (<span class="mono">${escapeHtml(doc.owner_email)}</span>)</span>
                <span>File: <span class="mono">${escapeHtml(doc.original_filename)}</span> (${formatBytes(doc.size_bytes)})</span>
                <span>ID: <span class="mono">${escapeHtml(doc.id)}</span></span>
                <span>Shared: ${escapeHtml(formatTime(doc.shared_at))}</span>
              </div>
            </div>
            <div class="doc-actions">
              <button class="btn btn-primary btn-sm" data-act="view-shared" data-id="${escapeHtml(doc.id)}">Open Secure Viewer</button>
              ${dlControl}
            </div>
          </article>
        `;
      })
      .join("");
  }

  // ------------------------------------------------------------------
  // Share & Immediate Revocation Drawer
  // ------------------------------------------------------------------
  async function openShareModal(docId) {
    const doc = state.owned.find((d) => d.id === docId);
    state.activeShareDocId = docId;
    $("share-modal-title").textContent = doc ? `Share: ${doc.title}` : "Manage Sharing";
    $("share-modal").classList.remove("hidden");
    await refreshShareGrants(docId);
  }

  function closeShareModal() {
    state.activeShareDocId = null;
    $("share-modal").classList.add("hidden");
  }

  async function refreshShareGrants(docId) {
    const data = await api(`/api/documents/${encodeURIComponent(docId)}/shares`);
    const list = $("share-grants-list");
    const shares = data.shares || [];
    if (!shares.length) {
      list.innerHTML = `<div class="empty-state">This document is private — no colleagues have been granted access yet.</div>`;
      return;
    }

    list.innerHTML = shares
      .map((s) => {
        const active = !s.revoked_at;
        const statusBadge = active
          ? s.permission === "download"
            ? `<span class="badge badge-emerald">Active · Download</span>`
            : `<span class="badge badge-amber">Active · View Only</span>`
          : `<span class="badge badge-crimson">Revoked · ${escapeHtml(formatTime(s.revoked_at))}</span>`;
        const linkUrl = s.share_token ? `${window.location.origin}/s/${s.share_token}` : "";

        return `
          <div class="grant-row">
            <div>
              <div><strong>${escapeHtml(s.user_name)}</strong> <span class="mono muted">${escapeHtml(s.user_email)}</span></div>
              <div style="margin-top:4px;">${statusBadge}</div>
            </div>
            <div class="grant-actions">
              ${
                active && linkUrl
                  ? `<button class="btn btn-ghost btn-sm" data-copy-link="${escapeHtml(linkUrl)}">Copy Link</button>
                     <button class="btn btn-danger btn-sm" data-revoke-uid="${escapeHtml(s.user_id)}">Revoke Now</button>`
                  : `<span class="mono muted">Terminated</span>`
              }
            </div>
          </div>
        `;
      })
      .join("");
  }

  // ------------------------------------------------------------------
  // Protected Viewer Modal
  // ------------------------------------------------------------------
  async function openDocumentViewer({ docId = null, shareToken = null }) {
    try {
      const meta = shareToken
        ? await api(`/api/share-links/${encodeURIComponent(shareToken)}`)
        : await api(`/api/documents/${encodeURIComponent(docId)}`);

      const access = meta.access_level;
      const isViewOnly = access === "view";
      const canDownload = access === "owner" || access === "admin" || access === "download";

      const viewUrl = shareToken
        ? `/api/share-links/${encodeURIComponent(shareToken)}/view?t=${Date.now()}`
        : `/api/documents/${encodeURIComponent(docId)}/view?t=${Date.now()}`;
      const dlUrl = shareToken
        ? `/api/share-links/${encodeURIComponent(shareToken)}/download`
        : `/api/documents/${encodeURIComponent(docId)}/download`;

      $("viewer-title").textContent = meta.title;
      $("viewer-meta").textContent = `${meta.original_filename} · ${formatBytes(meta.size_bytes)} · SHA-256 ${String(meta.sha256_hex).slice(0, 16)}…`;

      const badge = $("viewer-mode-badge");
      badge.textContent = access.toUpperCase();
      badge.className = `badge ${isViewOnly ? "badge-amber" : "badge-emerald"}`;

      $("viewer-download-btn").classList.toggle("hidden", !canDownload);
      $("viewer-restricted-pill").classList.toggle("hidden", canDownload);
      $("viewer-download-btn").onclick = () => triggerDownload(dlUrl);

      const wm = $("viewer-watermark");
      if (isViewOnly && state.user) {
        wm.textContent = `VIEW-ONLY · ${state.user.email} · ${new Date().toISOString()}`;
        wm.classList.remove("hidden");
      } else {
        wm.classList.add("hidden");
      }

      const content = $("viewer-content");
      content.innerHTML = `<div class="empty-state">Loading secure stream...</div>`;
      $("viewer-modal").classList.remove("hidden");

      const mime = String(meta.mime_type || "").toLowerCase();
      if (mime.startsWith("image/") && mime !== "image/svg+xml") {
        content.innerHTML = `<img src="${escapeHtml(viewUrl)}" alt="${escapeHtml(meta.title)}" />`;
      } else if (mime === "application/pdf") {
        content.innerHTML = `<iframe src="${escapeHtml(viewUrl)}" title="${escapeHtml(meta.title)}"></iframe>`;
      } else if (
        mime.startsWith("text/") ||
        mime === "application/json" ||
        mime === "application/xml" ||
        mime === "image/svg+xml"
      ) {
        const resp = await fetch(viewUrl, { credentials: "include" });
        if (!resp.ok) {
          const errJson = await resp.json().catch(() => ({}));
          throw new Error(errJson.detail || `Access refused (${resp.status})`);
        }
        const text = await resp.text();
        const pre = document.createElement("pre");
        pre.textContent = text;
        content.innerHTML = "";
        content.appendChild(pre);
        refreshChainBadge();
      } else {
        content.innerHTML = `
          <div class="empty-state">
            <p>Inline preview is not supported for <code>${escapeHtml(mime || "binary")}</code> files.</p>
            <p class="muted">${
              canDownload
                ? "Use the Download File button above to save a copy."
                : "This share is View-Only, so downloading this binary file is disabled by the server."
            }</p>
          </div>
        `;
      }
      if (mime.startsWith("image/") || mime === "application/pdf") {
        setTimeout(() => refreshChainBadge(), 500);
      }
    } catch (err) {
      toast(err.message || "Access refused", "error");
    }
  }

  async function openShareTokenLink(token) {
    await openDocumentViewer({ shareToken: token });
  }

  function triggerDownload(url) {
    window.location.assign(url);
  }

  function closeViewerModal() {
    $("viewer-content").innerHTML = "";
    $("viewer-modal").classList.add("hidden");
  }

  // ------------------------------------------------------------------
  // Audit Ledger & Integrity Verification
  // ------------------------------------------------------------------
  async function refreshChainBadge() {
    const badge = $("chain-badge");
    const text = $("chain-badge-text");
    try {
      const res = await api("/api/audit/verify");
      badge.classList.toggle("broken", !res.valid);
      text.textContent = res.valid
        ? `CHAIN VERIFIED · ${res.total_entries} ENTRIES`
        : `CHAIN TAMPER ALERT · SEQ ${res.broken_at_seq}`;
      return res;
    } catch {
      text.textContent = "CHAIN CHECK UNAVAILABLE";
      return null;
    }
  }

  async function refreshAuditLedger() {
    const action = $("audit-filter-action").value;
    const docId = $("audit-filter-doc").value.trim();
    const qs = new URLSearchParams();
    if (action) qs.set("action", action);
    if (docId) qs.set("document_id", docId);

    try {
      const data = await api(`/api/audit?${qs.toString()}`);
      const rows = data.entries || [];
      const tbody = $("audit-tbody");
      if (!rows.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="muted" style="text-align:center;padding:24px;">No audit events match this filter.</td></tr>`;
        return;
      }

      tbody.innerHTML = rows
        .map((r) => {
          const badgeClass =
            r.action === "revoke" || r.action === "delete"
              ? "badge-crimson"
              : r.action === "share" || r.action === "upload"
              ? "badge-emerald"
              : r.action === "view"
              ? "badge-amber"
              : "badge-cyan";
          const docCell = r.document_id
            ? `<div>${escapeHtml(r.document_title || "Untitled")}</div><div class="mono muted">${escapeHtml(r.document_id)}</div>`
            : `<span class="muted">—</span>`;
          const targetCell = r.target_email
            ? `<div>${escapeHtml(r.target_email)}</div><div class="mono muted">${escapeHtml(r.permission || "")}</div>`
            : r.permission
            ? `<span class="mono muted">${escapeHtml(r.permission)}</span>`
            : `<span class="muted">—</span>`;

          return `
            <tr>
              <td class="mono">#${escapeHtml(r.seq)}</td>
              <td class="mono">${escapeHtml(formatTime(r.created_at))}</td>
              <td>${escapeHtml(r.actor_email)}</td>
              <td><span class="badge ${badgeClass}">${escapeHtml(r.action)}</span></td>
              <td>${docCell}</td>
              <td>${targetCell}</td>
              <td class="mono" title="prev: ${escapeHtml(r.prev_hash)}&#10;hash: ${escapeHtml(r.entry_hash)}">
                ${escapeHtml(String(r.entry_hash).slice(0, 14))}…
              </td>
            </tr>
          `;
        })
        .join("");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function runVerifyAndShowBanner() {
    const res = await refreshChainBadge();
    const bar = $("verify-result-bar");
    if (!res) return;
    bar.classList.remove("hidden", "ok", "bad");
    if (res.valid) {
      bar.classList.add("ok");
      bar.textContent = `CRYPTOGRAPHIC VERIFICATION PASSED · ${res.total_entries} immutable entries · Head SHA-256: ${res.head_hash}`;
    } else {
      bar.classList.add("bad");
      bar.textContent = `TAMPER DETECTED at seq #${res.broken_at_seq}: ${res.reason}`;
    }
  }

  function switchWorkspaceTab(tab) {
    state.activeTab = tab;
    $("nav-docs").classList.toggle("active", tab === "docs");
    $("nav-audit").classList.toggle("active", tab === "audit");
    $("panel-docs").classList.toggle("hidden", tab !== "docs");
    $("panel-audit").classList.toggle("hidden", tab !== "audit");
    if (tab === "audit") {
      refreshAuditLedger();
    } else {
      refreshDocuments();
    }
  }

  // ------------------------------------------------------------------
  // Event Bindings
  // ------------------------------------------------------------------
  $("tab-login").addEventListener("click", () => switchAuthTab("login"));
  $("tab-signup").addEventListener("click", () => switchAuthTab("signup"));

  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: $("login-email").value,
          password: $("login-password").value,
        }),
      });
      toast("Signed in securely", "success");
      await enterAuthenticatedApp(res.user);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("signup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/auth/signup", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          display_name: $("signup-name").value,
          email: $("signup-email").value,
          password: $("signup-password").value,
        }),
      });
      toast("Vault account created", "success");
      await enterAuthenticatedApp(res.user);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("logout-btn").addEventListener("click", async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
    } catch {
      // ignore if already expired
    }
    showAuthGate();
    toast("Session terminated", "info");
  });

  $("nav-docs").addEventListener("click", () => switchWorkspaceTab("docs"));
  $("nav-audit").addEventListener("click", () => switchWorkspaceTab("audit"));

  $("upload-file").addEventListener("change", () => {
    const file = $("upload-file").files[0];
    $("upload-file-label").textContent = file ? `${file.name} (${formatBytes(file.size)})` : "Choose file (max 25 MB)";
  });

  $("upload-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("upload-file").files[0];
    if (!file) {
      toast("Please choose a file to upload", "error");
      return;
    }
    const form = new FormData();
    form.append("file", file);
    if ($("upload-title").value.trim()) {
      form.append("title", $("upload-title").value.trim());
    }
    $("upload-submit").disabled = true;
    try {
      await api("/api/documents", { method: "POST", body: form });
      $("upload-form").reset();
      $("upload-file-label").textContent = "Choose file (max 25 MB)";
      toast("Document uploaded privately", "success");
      await Promise.all([refreshDocuments(), refreshChainBadge()]);
    } catch (err) {
      toast(err.message, "error");
    } finally {
      $("upload-submit").disabled = false;
    }
  });

  document.addEventListener("click", async (e) => {
    const btn = e.target.closest("[data-act]");
    if (btn) {
      const act = btn.getAttribute("data-act");
      const id = btn.getAttribute("data-id");
      if (act === "view-owned" || act === "view-shared") {
        await openDocumentViewer({ docId: id });
      } else if (act === "download-owned" || act === "download-shared") {
        triggerDownload(`/api/documents/${encodeURIComponent(id)}/download`);
        setTimeout(() => refreshChainBadge(), 600);
      } else if (act === "share") {
        await openShareModal(id);
      } else if (act === "audit-doc") {
        $("audit-filter-doc").value = id;
        switchWorkspaceTab("audit");
      } else if (act === "delete") {
        if (!window.confirm("Permanently delete this document? Active shares will terminate immediately while audit history remains immutable.")) {
          return;
        }
        try {
          await api(`/api/documents/${encodeURIComponent(id)}`, { method: "DELETE" });
          toast("Document deleted and all shares terminated", "info");
          await Promise.all([refreshDocuments(), refreshChainBadge()]);
        } catch (err) {
          toast(err.message, "error");
        }
      }
      return;
    }

    const copyBtn = e.target.closest("[data-copy-link]");
    if (copyBtn) {
      const url = copyBtn.getAttribute("data-copy-link");
      await navigator.clipboard.writeText(url);
      toast("Share link copied to clipboard", "success");
      return;
    }

    const revokeBtn = e.target.closest("[data-revoke-uid]");
    if (revokeBtn && state.activeShareDocId) {
      const uid = revokeBtn.getAttribute("data-revoke-uid");
      try {
        await api(
          `/api/documents/${encodeURIComponent(state.activeShareDocId)}/shares/${encodeURIComponent(uid)}`,
          { method: "DELETE" }
        );
        toast("Access revoked immediately", "info");
        await Promise.all([
          refreshShareGrants(state.activeShareDocId),
          refreshDocuments(),
          refreshChainBadge(),
        ]);
      } catch (err) {
        toast(err.message, "error");
      }
    }
  });

  $("share-grant-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeShareDocId) return;
    try {
      await api(`/api/documents/${encodeURIComponent(state.activeShareDocId)}/shares`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: $("share-email").value,
          permission: $("share-permission").value,
        }),
      });
      $("share-email").value = "";
      toast("Access granted and logged", "success");
      await Promise.all([
        refreshShareGrants(state.activeShareDocId),
        refreshDocuments(),
        refreshChainBadge(),
      ]);
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("share-modal-close").addEventListener("click", closeShareModal);
  $("viewer-close-btn").addEventListener("click", closeViewerModal);

  // Defense-in-depth UI guard in view-only mode (real boundary is server-side 403 on /download)
  $("viewer-stage").addEventListener("contextmenu", (e) => {
    if (!$("viewer-watermark").classList.contains("hidden")) {
      e.preventDefault();
    }
  });

  $("chain-badge").addEventListener("click", () => {
    switchWorkspaceTab("audit");
    runVerifyAndShowBanner();
  });
  $("verify-chain-btn").addEventListener("click", runVerifyAndShowBanner);
  $("audit-apply-filter").addEventListener("click", refreshAuditLedger);
  $("audit-clear-filter").addEventListener("click", () => {
    $("audit-filter-action").value = "";
    $("audit-filter-doc").value = "";
    refreshAuditLedger();
  });

  bootstrap();
})();

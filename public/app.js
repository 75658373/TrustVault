const $ = (s) => document.querySelector(s);

const h = (tagName, attrs = {}, ...children) => {
  const el = document.createElement(tagName);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'on') {
      for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    } else if (k === 'class') {
      el.className = v;
    } else if (v !== false && v != null) {
      el.setAttribute(k, v === true ? '' : v);
    }
  }
  for (const child of children.flat()) {
    if (child != null && child !== false) {
      el.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
  }
  return el;
};

async function api(method, path, body, headers = {}) {
  const isBlob = body instanceof Blob;
  const res = await fetch(path, {
    method,
    headers: {
      ...(body && !isBlob ? { 'content-type': 'application/json' } : {}),
      ...headers,
    },
    body: isBlob ? body : body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || res.statusText || 'Request failed');
    err.status = res.status;
    throw err;
  }
  return data;
}

let me = null;
let currentTab = 'owned';
let searchTerm = '';
let healthSnapshot = null;
let renderGeneration = 0;

const tag = (label) => h('span', { class: `tag ${label}` }, label);
const fmtBytes = (n) =>
  n >= 1048576 ? `${(n / 1048576).toFixed(2)} MB` : `${Math.max(1, Math.ceil(n / 1024))} KB`;
const shortHash = (hex) => (hex ? `${hex.slice(0, 10)}…${hex.slice(-6)}` : '—');
const fmtTime = (iso) => (iso ? iso.replace('T', ' ').slice(0, 19) + ' UTC' : '—');
const go = (hashPath) => {
  location.hash = hashPath;
};

function initTheme() {
  const saved = localStorage.getItem('tv_theme') || 'auto';
  applyTheme(saved);
}

function applyTheme(mode) {
  if (mode === 'light' || mode === 'dark') {
    document.documentElement.setAttribute('data-theme', mode);
  } else {
    document.documentElement.removeAttribute('data-theme');
  }
  localStorage.setItem('tv_theme', mode);
}

function cycleTheme() {
  const cur = localStorage.getItem('tv_theme') || 'auto';
  const next = cur === 'auto' ? 'light' : cur === 'light' ? 'dark' : 'auto';
  applyTheme(next);
  renderNav();
}

async function refreshHealth() {
  try {
    healthSnapshot = await api('GET', '/api/health');
    const fh = $('#footer-health');
    if (fh) {
      fh.textContent = healthSnapshot.chainValid
        ? `CHAIN VERIFIED · ${healthSnapshot.entryCount} LEDGER ENTRIES`
        : 'CHAIN ALERT';
    }
  } catch {
    // Ignore transient offline status
  }
}

function renderNav() {
  const nav = $('#nav');
  nav.replaceChildren();
  const [, page] = location.hash.split('/');
  const themeMode = localStorage.getItem('tv_theme') || 'auto';

  if (me) {
    nav.append(
      h('button', { class: !page ? 'on' : '', on: { click: () => go('/') } }, 'My Vault'),
      h(
        'button',
        { class: page === 'audit' ? 'on' : '', on: { click: () => go('/audit') } },
        me.role === 'ADMIN' ? 'Audit Ledger' : 'My Audit Trail'
      ),
      h(
        'button',
        { class: page === 'guarantees' ? 'on' : '', on: { click: () => go('/guarantees') } },
        'Guarantees'
      )
    );
  }

  nav.append(
    h(
      'button',
      {
        class: 'pill-btn',
        title: 'Switch color theme (Auto / Paper / Obsidian)',
        on: { click: cycleTheme },
      },
      `Theme: ${themeMode.toUpperCase()}`
    )
  );

  if (me) {
    nav.append(
      h(
        'button',
        {
          on: {
            click: async () => {
              await api('POST', '/api/logout');
              me = null;
              go('/');
              render();
            },
          },
        },
        `Sign out (${me.email})`
      )
    );
  }
}

async function boot() {
  initTheme();
  await refreshHealth();
  try {
    me = await api('GET', '/api/me');
  } catch {
    me = null;
  }
  render();
}

async function render() {
  const gen = ++renderGeneration;
  const app = $('#app');
  app.replaceChildren();
  renderNav();

  const [, page, id] = location.hash.split('/');
  if (!me) {
    app.append(authView());
    return;
  }

  try {
    let view;
    if (page === 'doc' && id) {
      view = await docView(id);
    } else if (page === 'audit') {
      view = await auditView();
    } else if (page === 'guarantees') {
      view = guaranteesView();
    } else {
      view = await vaultView();
    }
    if (gen !== renderGeneration) return;
    app.replaceChildren(view);
  } catch (err) {
    if (gen !== renderGeneration) return;
    app.replaceChildren(
      h('div', { class: 'card card-ink' },
        h('h2', {}, 'Access / Request Notice'),
        h('p', { class: 'err' }, err.message),
        h('button', { class: 'b', on: { click: () => go('/') } }, '← Return to My Vault')
      )
    );
  }
}

function authView() {
  let isRegister = false;
  const formCard = h('div', { class: 'card card-ink auth-box' });
  const err = h('p', { class: 'err' });

  const drawForm = () => {
    const nameInput = h('input', {
      placeholder: 'Full Name (e.g. Alice Vance)',
      autocomplete: 'name',
      style: isRegister ? '' : 'display:none',
    });
    const emailInput = h('input', {
      type: 'email',
      placeholder: 'colleague@organization.com',
      autocomplete: 'email',
    });
    const pwInput = h('input', {
      type: 'password',
      placeholder: 'Password (8+ characters)',
      autocomplete: isRegister ? 'new-password' : 'current-password',
    });

    const submit = async (e) => {
      e.preventDefault();
      err.textContent = '';
      try {
        me = await api('POST', isRegister ? '/api/register' : '/api/login', {
          name: nameInput.value,
          email: emailInput.value,
          password: pwInput.value,
        });
        await refreshHealth();
        go('/');
        render();
      } catch (ex) {
        err.textContent = ex.message;
      }
    };

    formCard.replaceChildren(
      h('h2', { style: 'margin-top:0' }, isRegister ? 'Create Vault Account' : 'Sign In to TrustVault'),
      h('form', { on: { submit } },
        isRegister ? h('label', { class: 'mono' }, 'NAME') : null,
        nameInput,
        h('label', { class: 'mono' }, 'EMAIL ADDRESS'),
        emailInput,
        h('label', { class: 'mono' }, 'PASSPHRASE'),
        pwInput,
        err,
        h('div', { class: 'row', style: 'margin-top:8px' },
          h('button', { class: 'b primary', type: 'submit' }, isRegister ? 'Register & Open Vault' : 'Unlock Vault'),
          h(
            'button',
            {
              class: 'b',
              type: 'button',
              on: {
                click: () => {
                  isRegister = !isRegister;
                  err.textContent = '';
                  drawForm();
                },
              },
            },
            isRegister ? 'I have an account' : 'New account?'
          )
        )
      )
    );
  };

  drawForm();

  const chainOk = healthSnapshot?.chainValid !== false;
  const ledgerBadge = healthSnapshot
    ? h('span', { class: `seal ${chainOk ? 'ALLOWED' : 'DENIED'}` },
        chainOk
          ? `LEDGER SEALED · ${healthSnapshot.entryCount} ENTRIES`
          : 'CHAIN INTEGRITY ALERT'
      )
    : h('span', { class: 'seal INFO' }, 'LEDGER INITIALIZING');

  const manifesto = h('div', { class: 'card' },
    h('div', { class: 'row' },
      h('h2', { style: 'margin:0' }, 'Cryptographic Custody Dossier'),
      ledgerBadge
    ),
    h('p', { style: 'margin-top:14px' },
      'TrustVault enforces zero-trust document custody. Uploaded files are encrypted at rest with per-document AES-256-GCM keys, every permission is evaluated server-side, revocations take effect instantaneously across all endpoints and share tokens, and every security event is sealed into an append-only SHA-256 hash chain.'
    ),
    h('ul', { class: 'guarantee-list' },
      h('li', {}, h('strong', {}, 'G1'), 'Server-enforced authorization on every document ID, metadata call, view, and download.'),
      h('li', {}, h('strong', {}, 'G2'), 'Instant revocation kills direct API access and issued user-bound share tokens immediately.'),
      h('li', {}, h('strong', {}, 'G3'), 'VIEW grants permit sandboxed inline inspection only; server refuses downloads with HTTP 403.'),
      h('li', {}, h('strong', {}, 'G4'), 'Owner-only sharing, revocation, and deletion; Admins govern and audit without reading private files.'),
      h('li', {}, h('strong', {}, 'G5'), 'Append-only SQLite triggers + cryptographic SHA-256 hash chain prevent silent audit tampering.')
    )
  );

  return h('div', { class: 'auth-grid' }, manifesto, formCard);
}

async function vaultView() {
  const data = await api('GET', '/api/documents');
  const root = h('div');

  const chainOk = healthSnapshot?.chainValid !== false;
  root.append(
    h('div', { class: 'stat-grid' },
      statCell('OWNED BY ME', String(data.owned.length), 'Private by default'),
      statCell('SHARED WITH ME', String(data.shared.length), 'Server-verified grants'),
      statCell('ENCRYPTION', 'AES-256-GCM', 'Per-doc wrapped DEK'),
      statCell('AUDIT CHAIN', chainOk ? 'VERIFIED' : 'BROKEN', `${healthSnapshot?.entryCount ?? '—'} chained rows`)
    )
  );

  // Upload Desk
  const fileInput = h('input', { type: 'file', style: 'display:none' });
  const titleInput = h('input', { placeholder: 'Optional dossier title (defaults to filename)' });
  const classSelect = h('select', {},
    h('option', { value: 'CONFIDENTIAL' }, 'Classification: CONFIDENTIAL'),
    h('option', { value: 'RESTRICTED' }, 'Classification: RESTRICTED'),
    h('option', { value: 'INTERNAL' }, 'Classification: INTERNAL')
  );
  const pickedLabel = h('span', { class: 'mono' }, 'Drop any file here or choose from disk (10 MB max, private by default)');
  const uploadErr = h('div', { class: 'err' });
  let selectedFile = null;

  const setPicked = (f) => {
    selectedFile = f;
    uploadErr.textContent = '';
    if (f) {
      pickedLabel.textContent = `Selected: ${f.name} (${fmtBytes(f.size)}, ${f.type || 'application/octet-stream'})`;
      if (!titleInput.value) titleInput.value = f.name;
    }
  };

  fileInput.addEventListener('change', () => setPicked(fileInput.files[0] || null));

  const dropzone = h('div', {
    class: 'dropzone',
    on: {
      dragover: (e) => {
        e.preventDefault();
        dropzone.classList.add('drag');
      },
      dragleave: () => dropzone.classList.remove('drag'),
      drop: (e) => {
        e.preventDefault();
        dropzone.classList.remove('drag');
        if (e.dataTransfer?.files?.[0]) setPicked(e.dataTransfer.files[0]);
      },
    },
  },
    h('div', { class: 'row' },
      pickedLabel,
      h('button', { class: 'b small', type: 'button', on: { click: () => fileInput.click() } }, 'Browse File')
    ),
    fileInput,
    h('div', { class: 'upload-fields' },
      titleInput,
      classSelect,
      h('button', {
        class: 'b primary',
        type: 'button',
        on: {
          click: async () => {
            uploadErr.textContent = '';
            if (!selectedFile) {
              uploadErr.textContent = 'Select a file to encrypt and upload.';
              return;
            }
            try {
              const created = await api('POST', '/api/documents', selectedFile, {
                'content-type': selectedFile.type || 'application/octet-stream',
                'x-filename': encodeURIComponent(selectedFile.name),
                'x-title': encodeURIComponent(titleInput.value.trim() || selectedFile.name),
                'x-classification': classSelect.value,
              });
              await refreshHealth();
              go(`/doc/${created.id}`);
              render();
            } catch (ex) {
              uploadErr.textContent = ex.message;
            }
          },
        },
      }, 'Encrypt & Deposit')
    ),
    uploadErr
  );

  root.append(h('h2', {}, 'Encrypted Intake Desk'), dropzone);

  // Tabs & filter
  const searchInput = h('input', {
    placeholder: 'Filter by title, filename, or owner...',
    value: searchTerm,
    style: 'min-width: 250px;',
    on: {
      input: () => {
        searchTerm = searchInput.value;
        drawList();
      },
    },
  });

  root.append(
    h('div', { class: 'toolbar' },
      h('div', { class: 'tabs', style: 'margin:0;border:0' },
        h('button', {
          class: currentTab === 'owned' ? 'on' : '',
          on: { click: () => { currentTab = 'owned'; render(); } },
        }, `Owned by me (${data.owned.length})`),
        h('button', {
          class: currentTab === 'shared' ? 'on' : '',
          on: { click: () => { currentTab = 'shared'; render(); } },
        }, `Shared with me (${data.shared.length})`)
      ),
      searchInput
    )
  );

  const listWrap = h('div');
  root.append(listWrap);

  const drawList = () => {
    listWrap.replaceChildren();
    const q = searchTerm.trim().toLowerCase();
    const rawItems = data[currentTab] || [];
    const items = q
      ? rawItems.filter((x) =>
          [x.title, x.name, x.owner, x.classification]
            .filter(Boolean)
            .some((v) => v.toLowerCase().includes(q))
        )
      : rawItems;

    if (!items.length) {
      listWrap.append(
        h('div', { class: 'card mono' },
          rawItems.length
            ? 'No documents match your filter.'
            : currentTab === 'owned'
              ? 'Vault is empty. Encrypted deposits stay strictly private until you share them.'
              : 'No colleagues have shared a document with you yet.'
        )
      );
      return;
    }

    for (const doc of items) {
      const roleTag = doc.permission || 'OWNER';
      listWrap.append(
        h('div', { class: 'card row' },
          h('div', {},
            h('div', { class: 'row row-start', style: 'gap:8px;margin-bottom:4px' },
              h('strong', {}, doc.title),
              tag(doc.classification || 'CONFIDENTIAL'),
              tag(roleTag)
            ),
            h('div', { class: 'mono' },
              `${doc.name} · ${fmtBytes(doc.size)} · sha256:${shortHash(doc.sha256)}` +
                (doc.owner ? ` · from ${doc.owner}` : ` · ${doc.share_count || 0} active share(s)`)
            )
          ),
          h('div', { class: 'row', style: 'gap:8px' },
            h('button', { class: 'b', on: { click: () => go(`/doc/${doc.id}`) } }, 'Inspect Dossier')
          )
        )
      );
    }
  };

  drawList();
  return root;
}

function statCell(label, value, sub) {
  return h('div', { class: 'stat-cell' },
    h('div', { class: 'meta-label' }, label),
    h('div', { class: 'stat-val' }, value),
    h('div', { class: 'mono' }, sub)
  );
}

async function docView(id) {
  const doc = await api('GET', `/api/documents/${id}`);
  const root = h('div');

  root.append(
    h('div', { class: 'row' },
      h('button', { class: 'b', on: { click: () => go('/') } }, '← Back to Vault'),
      h('span', { class: `seal ${doc.access}` }, `${doc.access} ACCESS`)
    ),
    h('h2', { style: 'margin-top:20px' }, 'Document Dossier'),
    h('div', { class: 'row row-start', style: 'gap:10px' },
      h('h1', { style: 'margin:0;font-size:24px' }, doc.title),
      tag(doc.classification || 'CONFIDENTIAL')
    ),
    h('div', { class: 'meta-grid' },
      metaBox('DOCUMENT ID', doc.id),
      metaBox('ORIGINAL FILENAME', `${doc.name} (${doc.mime})`),
      metaBox('SIZE & CUSTODY', `${fmtBytes(doc.size)} · AES-256-GCM`),
      metaBox('PLAINTEXT SHA-256', doc.sha256),
      metaBox('OWNER', `${doc.owner_name} (${doc.owner})`),
      metaBox('DEPOSITED AT', fmtTime(doc.created_at))
    )
  );

  // Content Viewer & Download actions
  const actionErr = h('div', { class: 'err' });
  const viewerSlot = h('div');

  if (doc.access !== 'ADMIN') {
    const actions = h('div', { class: 'row row-start', style: 'margin:14px 0;gap:10px' },
      h('button', {
        class: 'b primary',
        on: {
          click: () => {
            actionErr.textContent = '';
            viewerSlot.replaceChildren(
              h('div', { class: 'mono', style: 'margin-top:10px' },
                'Sandboxed inline preview (Cache-Control: no-store, CSP sandbox enforced by server)'
              ),
              h('iframe', {
                class: 'viewer-frame',
                sandbox: '',
                src: `/api/documents/${id}/view?t=${Date.now()}`,
              })
            );
          },
        },
      }, 'Open Sandboxed Viewer'),
      h('button', {
        class: 'b',
        on: {
          click: async () => {
            actionErr.textContent = '';
            if (doc.access === 'VIEW') {
              // Probe server endpoint cleanly to show real server-side 403 enforcement
              try {
                await api('GET', `/api/documents/${id}/download`);
              } catch (ex) {
                actionErr.textContent = `Server blocked download (HTTP ${ex.status}): ${ex.message}`;
              }
              return;
            }
            location.href = `/api/documents/${id}/download`;
          },
        },
      }, 'Download File'),
      doc.access === 'VIEW'
        ? h('span', { class: 'mono' }, 'View-only grant: server refuses /download with HTTP 403.')
        : null
    );
    root.append(actions, actionErr, viewerSlot);
  } else {
    root.append(
      h('div', { class: 'card mono' },
        'Zero-trust separation of duties: Administrators can govern sharing and inspect the audit ledger, but cannot decrypt or view private document contents.'
      )
    );
  }

  // Owner / Admin Management Panel
  if (doc.manage) {
    const emailInput = h('input', { type: 'email', placeholder: 'colleague@organization.com', style: 'min-width:250px' });
    const permSelect = h('select', {},
      h('option', { value: 'VIEW' }, 'VIEW ONLY (inline sandboxed)'),
      h('option', { value: 'DOWNLOAD' }, 'DOWNLOAD (view + download)')
    );
    const shareErr = h('div', { class: 'err' });
    const shareLinkSlot = h('div');

    root.append(
      h('h2', {}, 'Access Control & Immediate Revocation'),
      h('div', { class: 'card' },
        h('div', { class: 'row row-start' },
          emailInput,
          permSelect,
          h('button', {
            class: 'b primary',
            on: {
              click: async () => {
                shareErr.textContent = '';
                try {
                  const res = await api('POST', `/api/documents/${id}/share`, {
                    email: emailInput.value,
                    permission: permSelect.value,
                  });
                  await refreshHealth();
                  const fullViewUrl = `${location.origin}${res.links.view}`;
                  const fullDlUrl = `${location.origin}${res.links.download}`;
                  shareLinkSlot.replaceChildren(
                    h('div', { class: 'share-token-box' },
                      h('div', { class: 'ok-msg' }, `Access granted (${res.share.permission}) to ${res.share.email}. User-bound share links issued:`),
                      h('div', { class: 'mono' }, `View link: ${fullViewUrl}`),
                      h('div', { class: 'mono' }, `Download link: ${fullDlUrl}`),
                      h('div', { class: 'mono', style: 'margin-top:4px' }, 'Note: Links require recipient login and stop working instantly on Revoke.')
                    )
                  );
                  emailInput.value = '';
                  // Re-fetch shares & audit without losing the shareLinkSlot by updating sub-sections
                  await drawManageLists();
                } catch (ex) {
                  shareErr.textContent = ex.message;
                }
              },
            },
          }, 'Grant Access')
        ),
        shareErr,
        shareLinkSlot
      )
    );

    const sharesList = h('div');
    const docAuditWrap = h('div');
    root.append(sharesList, docAuditWrap);

    const drawManageLists = async () => {
      const latest = await api('GET', `/api/documents/${id}`);
      const auditRows = await api('GET', `/api/documents/${id}/audit`);

      sharesList.replaceChildren();
      if (!latest.shares.length) {
        sharesList.append(h('p', { class: 'mono' }, 'Private — not currently shared with any user.'));
      } else {
        for (const s of latest.shares) {
          const nextPerm = s.permission === 'VIEW' ? 'DOWNLOAD' : 'VIEW';
          sharesList.append(
            h('div', { class: 'card row' },
              h('div', {},
                h('strong', {}, s.name || s.email),
                ' ',
                h('span', { class: 'mono' }, `(${s.email}) `),
                tag(s.permission),
                h('div', { class: 'mono' }, `Granted ${fmtTime(s.updated_at)} · ${s.active_links || 0} active share link(s)`)
              ),
              h('div', { class: 'row', style: 'gap:8px' },
                h('button', {
                  class: 'b small',
                  on: {
                    click: async () => {
                      await api('POST', `/api/documents/${id}/share`, {
                        email: s.email,
                        permission: nextPerm,
                      });
                      await refreshHealth();
                      await drawManageLists();
                    },
                  },
                }, `Switch to ${nextPerm}`),
                h('button', {
                  class: 'b small red',
                  on: {
                    click: async () => {
                      await api('POST', `/api/documents/${id}/revoke`, { userId: s.user_id });
                      shareLinkSlot.replaceChildren();
                      await refreshHealth();
                      await drawManageLists();
                    },
                  },
                }, 'Revoke Now')
              )
            )
          );
        }
      }

      docAuditWrap.replaceChildren(
        h('h2', {}, 'Document Audit Trail (Append-Only)'),
        auditTable(auditRows)
      );
    };

    await drawManageLists();

    root.append(
      h('div', { style: 'margin-top:20px' },
        h('button', {
          class: 'b red',
          on: {
            click: async () => {
              if (!confirm('Permanently delete this document and revoke all shares? Audit history remains in the ledger.')) return;
              await api('DELETE', `/api/documents/${id}`);
              await refreshHealth();
              go('/');
              render();
            },
          },
        }, 'Delete Document & Wipe Ciphertext')
      )
    );
  }

  return root;
}

function metaBox(label, val) {
  return h('div', { class: 'meta-item' },
    h('div', { class: 'meta-label' }, label),
    h('div', { class: 'mono', style: 'color:var(--ink)' }, val)
  );
}

function auditTable(rows) {
  if (!rows.length) {
    return h('div', { class: 'card mono' }, 'No audit entries recorded yet.');
  }
  return h('div', { class: 'table-wrap' },
    h('table', {},
      h('thead', {},
        h('tr', {}, ...['#', 'Timestamp', 'Actor', 'Action', 'Document', 'Result', 'Detail', 'Entry Hash'].map((col) => h('th', {}, col)))
      ),
      h('tbody', {},
        ...rows.map((r) =>
          h('tr', {},
            h('td', {}, r.seq),
            h('td', {}, fmtTime(r.ts)),
            h('td', {}, r.actor),
            h('td', {}, r.action),
            h('td', {}, r.doc_id ? r.doc_id.slice(0, 8) + '…' : '—'),
            h('td', {}, tag(r.status)),
            h('td', {}, r.detail),
            h('td', { title: `prev: ${r.prev_hash}\nentry: ${r.entry_hash}` }, shortHash(r.entry_hash))
          )
        )
      )
    )
  );
}

async function auditView() {
  const data = await api('GET', '/api/audit');
  const chain = data.chain;
  const root = h('div');

  let filterStatus = 'ALL';
  let filterAction = 'ALL';

  const statusSel = h('select', { on: { change: () => { filterStatus = statusSel.value; drawRows(); } } },
    h('option', { value: 'ALL' }, 'All Results'),
    h('option', { value: 'ALLOWED' }, 'ALLOWED only'),
    h('option', { value: 'DENIED' }, 'DENIED only'),
    h('option', { value: 'INFO' }, 'INFO only')
  );

  const actions = [...new Set(data.rows.map((r) => r.action))];
  const actionSel = h('select', { on: { change: () => { filterAction = actionSel.value; drawRows(); } } },
    h('option', { value: 'ALL' }, 'All Actions'),
    ...actions.map((a) => h('option', { value: a }, a))
  );

  const tableSlot = h('div');

  const drawRows = () => {
    const filtered = data.rows.filter((r) => {
      if (filterStatus !== 'ALL' && r.status !== filterStatus) return false;
      if (filterAction !== 'ALL' && r.action !== filterAction) return false;
      return true;
    });
    tableSlot.replaceChildren(auditTable(filtered));
  };

  root.append(
    h('div', { class: 'row' },
      h('div', {},
        h('h2', { style: 'margin-top:0' },
          data.scope === 'ADMIN' ? 'System Audit Ledger (Append-Only)' : 'My Documents Audit Trail (Append-Only)'
        ),
        h('div', { class: 'mono' },
          chain.head ? `Chain Head SHA-256: ${chain.head}` : 'Genesis chain empty'
        )
      ),
      h('span', { class: `seal ${chain.valid ? 'ALLOWED' : 'DENIED'}` },
        chain.valid
          ? `CHAIN VERIFIED · ${chain.count} ENTRIES`
          : `TAMPERING DETECTED AT #${chain.brokenAt}`
      )
    ),
    h('div', { class: 'toolbar' },
      h('div', { class: 'row row-start', style: 'gap:8px' }, statusSel, actionSel),
      h('button', {
        class: 'b',
        on: {
          click: async () => {
            await refreshHealth();
            render();
          },
        },
      }, 'Re-verify Hash Chain')
    ),
    tableSlot
  );

  drawRows();
  return root;
}

function guaranteesView() {
  const items = [
    ['G1 — No Unauthorised Access', 'Every document endpoint resolves permissions through resolveDocumentAccess() on the server. Guessing a UUID, calling /view or /download directly, or probing metadata returns HTTP 403 and writes a DENIED audit entry.'],
    ['G2 — Immediate Revocation', 'Revoking a user deletes their row in shares and marks all user-bound share_links as revoked_at in a single SQLite transaction. Direct ID endpoints and previously issued share tokens fail immediately on the next request.'],
    ['G3 — Permission Levels Enforced', 'VIEW grants permit /view (with CSP sandbox and Cache-Control: no-store) while /download returns HTTP 403. Only OWNER or ADMIN can invoke /share, /revoke, or DELETE.'],
    ['G4 — Owners Only & Zero-Trust Admin', 'Only the document owner (or an admin for governance) can share, revoke, or delete. Admins are explicitly blocked from /view and /download so private document contents remain confidential.'],
    ['G5 — Complete & Tamper-Evident Audit Trail', 'Every security event appends one chained SHA-256 entry inside an IMMEDIATE SQLite transaction. SQLite triggers block UPDATE and DELETE on audit_log, and verifyAuditChain() detects any sequence gap or hash mismatch.'],
  ];

  return h('div', {},
    h('h2', {}, 'Security Guarantees Specification'),
    ...items.map(([title, desc]) =>
      h('div', { class: 'card' },
        h('h3', {}, title),
        h('p', { style: 'margin:4px 0 0' }, desc)
      )
    )
  );
}

addEventListener('hashchange', render);
boot();

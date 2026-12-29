const { invoke } = window.__TAURI__.core;
const dialog = window.__TAURI__.dialog;

const AUTO_LOCK_MS = 5 * 60 * 1000;
let state = {
  vaultStatus: null,
  entries: [],
  selectedId: null,
  filter: "all",
  search: "",
  showPassword: false,
  lastActivity: Date.now(),
  toastTimer: null,
};

const $ = (id) => document.getElementById(id);
const ico = (name) => `<svg class="ico" aria-hidden="true"><use href="#i-${name}"/></svg>`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Shows a spinner on the button and blocks double-clicks while fn runs.
// With a label, the button says what it is doing instead of only spinning.
async function busy(btn, fn, label) {
  if (!btn || btn.disabled) return;
  const html = btn.innerHTML;
  btn.classList.add(label ? "busy" : "loading");
  if (label) btn.innerHTML = `<span class="spinner"></span>${label}`;
  btn.disabled = true;
  try {
    return await fn();
  } finally {
    btn.classList.remove("loading", "busy");
    if (label) btn.innerHTML = html;
    btn.disabled = false;
  }
}

async function copy(btn, secret, msg) {
  try {
    await invoke("copy_secret", { secret, clearAfterSecs: 20 });
  } catch (err) {
    showToast(String(err));
    return;
  }
  flashCopied(btn);
  showToast(`${msg}. Limpa em 20 s.`);
}

function showError(id, msg, input) {
  $(id).innerHTML = `${ico("alert")}<span>${escapeHtml(msg)}</span>`;
  $(id).classList.remove("hidden");
  input?.setAttribute("aria-invalid", "true");
}

function clearError(id) {
  $(id).classList.add("hidden");
  $(id).closest("form, .modal-body")?.querySelectorAll("[aria-invalid]").forEach((el) => el.removeAttribute("aria-invalid"));
}

function setPwVisible(id, visible) {
  const btn = document.querySelector(`.toggle-pw[data-target="${id}"]`);
  $(id).type = visible ? "text" : "password";
  btn.innerHTML = ico(visible ? "eye-off" : "eye");
  btn.setAttribute("aria-label", visible ? "Ocultar senha" : "Mostrar senha");
}

const categoryLabel = (value) =>
  [...$("ef-category").options].find((o) => o.value === value)?.text ?? value;

const formatCode = (c) => (c.length === 6 ? `${c.slice(0, 3)} ${c.slice(3)}` : c);
// Read digit by digit: "4 8 2, 9 1 3".
const spokenCode = (c) => formatCode(c).split(" ").map((g) => [...g].join(" ")).join(", ");

function flashCopied(btn) {
  if (!btn || btn.classList.contains("copied")) return;
  const html = btn.innerHTML;
  btn.style.minWidth = `${btn.offsetWidth}px`;
  btn.classList.add("copied");
  btn.innerHTML = `${ico("check")}Copiado`;
  setTimeout(() => {
    btn.classList.remove("copied");
    btn.innerHTML = html;
    btn.style.minWidth = "";
  }, 1400);
}

// Fades a view out before the next one is shown.
async function leaveView(id) {
  $(id).classList.add("leaving"); // removed by refreshAuthScreen once the view is hidden
  await sleep(260);
}

function renderSkeleton() {
  $("entry-list").innerHTML = Array.from({ length: 6 }, () =>
    `<div class="skeleton-row"><div class="sk sk-avatar"></div><div class="sk-lines"><div class="sk sk-line"></div><div class="sk sk-line short"></div></div></div>`
  ).join("");
  $("detail-empty").classList.add("hidden");
  $("detail-card").classList.remove("hidden");
  $("detail-card").innerHTML = `
    <div class="skeleton-detail">
      <div class="skeleton-row"><div class="sk sk-avatar lg"></div><div class="sk-lines"><div class="sk sk-line"></div><div class="sk sk-line short"></div></div></div>
      <div class="sk sk-block"></div>
      <div class="sk sk-block tall"></div>
    </div>`;
  state.renderedId = null;
}

function showToast(msg) {
  const el = $("toast");
  el.textContent = msg;
  el.classList.remove("show");
  void el.offsetWidth; // restart progress bar
  el.classList.add("show");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => el.classList.remove("show"), 3500);
}

// showModal() traps focus; the toast moves along because everything outside the dialog is inert.
function openModal(id) {
  const el = $(id);
  if (el.open) return;
  el.dataset.opener = document.activeElement?.id ?? "";
  el.append($("toast"));
  el.showModal();
}

// Plays the exit animation before closing the modal.
function closeModal(id) {
  const el = $(id);
  if (!el.open || el.classList.contains("closing")) return;
  el.classList.add("closing");
  setTimeout(() => el.close(), 180);
}

// Restarts a CSS entrance animation on an element that stays mounted.
function replayAnim(el) {
  el.style.animation = "none";
  void el.offsetHeight;
  el.style.animation = "";
}

// Replaces a native <select> (GTK popup ignores the dark theme) with a styled dropdown.
function enhanceSelect(sel) {
  const wrap = document.createElement("div");
  wrap.className = "select";
  wrap.innerHTML = `
    <button type="button" class="select-trigger" aria-haspopup="listbox" aria-expanded="false" aria-labelledby="${sel.id}-label ${sel.id}-value"><span id="${sel.id}-value" class="select-label"></span><svg class="ico select-chevron" aria-hidden="true"><use href="#i-chevron"/></svg></button>
    <div class="select-menu" role="listbox">${[...sel.options]
      .map((o) => `<button type="button" class="select-option" role="option" data-value="${escapeHtml(o.value)}">${o.dataset.icon ? ico(o.dataset.icon) : ""}${escapeHtml(o.text)}</button>`)
      .join("")}</div>`;
  sel.after(wrap);
  sel.hidden = true;
  const trigger = wrap.querySelector(".select-trigger");
  const setOpen = (open) => {
    wrap.classList.toggle("open", open);
    trigger.setAttribute("aria-expanded", open);
  };
  const close = () => setOpen(false);
  trigger.addEventListener("click", () => setOpen(!wrap.classList.contains("open")));
  wrap.querySelectorAll(".select-option").forEach((opt) =>
    opt.addEventListener("click", () => {
      sel.value = opt.dataset.value;
      sel.dispatchEvent(new Event("change"));
      syncSelect(sel);
      close();
      trigger.focus();
    })
  );
  document.addEventListener("click", (e) => !wrap.contains(e.target) && close());
  wrap.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setOpen(true);
      const opts = [...wrap.querySelectorAll(".select-option")];
      const i = opts.indexOf(document.activeElement);
      const from = i < 0 ? sel.selectedIndex - (e.key === "ArrowDown" ? 1 : -1) : i;
      opts[(from + (e.key === "ArrowDown" ? 1 : -1) + opts.length) % opts.length].focus();
      return;
    }
    if (e.key !== "Escape" || !wrap.classList.contains("open")) return;
    e.preventDefault(); // close only the list, not the dialog around it
    close();
    trigger.focus();
  });
  syncSelect(sel);
}

function syncSelect(sel) {
  const wrap = sel.nextElementSibling;
  const o = sel.selectedOptions[0];
  wrap.querySelector(".select-label").innerHTML = o ? `${o.dataset.icon ? ico(o.dataset.icon) : ""}${escapeHtml(o.text)}` : "";
  wrap.querySelectorAll(".select-option").forEach((b) => {
    b.classList.toggle("selected", b.dataset.value === sel.value);
    b.setAttribute("aria-selected", b.dataset.value === sel.value);
  });
}

function escapeHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function bumpActivity() {
  state.lastActivity = Date.now();
}

async function refreshAuthScreen() {
  const st = await invoke("get_vault_status");
  state.vaultStatus = st;
  $("auth-vault-path").textContent = st.vaultPath;
  $("auth-vault-path").title = st.vaultPath;

  if (st.unlocked) {
    $("auth-view").classList.add("hidden");
    $("auth-view").classList.remove("leaving");
    const entering = $("app-view").classList.contains("hidden");
    $("app-view").classList.remove("hidden");
    if (entering) {
      renderSkeleton();
      await sleep(420);
    }
    await loadDashboard();
    return;
  }

  document.querySelectorAll("dialog[open]").forEach((d) => d.close());
  $("app-view").classList.add("hidden");
  $("app-view").classList.remove("leaving");
  $("auth-view").classList.remove("hidden");
  clearError("create-error");
  clearError("unlock-error");
  setPwVisible("create-pw", false);
  setPwVisible("unlock-pw", false);
  $("create-strength").textContent = "";

  if (!st.exists) {
    $("create-form").classList.remove("hidden");
    $("unlock-form").classList.add("hidden");
  } else {
    $("create-form").classList.add("hidden");
    $("unlock-form").classList.remove("hidden");
    $("unlock-2fa-group").classList.add("hidden");
    $("unlock-2fa").value = "";
    if (st.requiresKeyfile) {
      $("unlock-kf-group").classList.remove("hidden");
    } else {
      $("unlock-kf-group").classList.add("hidden");
    }
  }
  $(st.exists ? "unlock-pw" : "create-pw").focus();
}

async function loadDashboard() {
  const [st, entries] = await Promise.all([
    invoke("get_vault_status"),
    invoke("list_entries"),
  ]);
  state.vaultStatus = st;
  state.entries = entries;

  $("sidebar-count").textContent = `${entries.length} ${entries.length === 1 ? "credencial" : "credenciais"}`;
  const pill = $("badge-2fa");
  if (st.vault2faEnabled) {
    pill.textContent = "ligado";
    pill.className = "pill on";
  } else {
    pill.textContent = "desligado";
    pill.className = "pill off";
  }

  if (!state.selectedId || !entries.some((e) => e.id === state.selectedId)) {
    state.selectedId = entries[0]?.id ?? null;
  }

  renderList(true);
  renderDetail();
}

function getFilteredEntries() {
  const q = state.search.trim().toLowerCase();
  return state.entries.filter((e) => {
    if (state.filter === "favorites" && !e.favorite) return false;
    if (state.filter !== "all" && state.filter !== "favorites" && e.category !== state.filter) {
      return false;
    }
    if (!q) return true;
    return (
      e.title.toLowerCase().includes(q) ||
      (e.email && e.email.toLowerCase().includes(q)) ||
      (e.username && e.username.toLowerCase().includes(q)) ||
      (e.url && e.url.toLowerCase().includes(q)) ||
      e.tags.some((t) => t.toLowerCase().includes(q))
    );
  });
}

function renderList(animate = false) {
  const container = $("entry-list");
  const list = getFilteredEntries();
  if (list.length === 0) {
    container.innerHTML = `<div class="muted" style="padding:20px;text-align:center;font-size:13px;">${state.entries.length ? "Nenhuma credencial encontrada." : "Nenhuma credencial ainda. Crie a primeira."}</div>`;
    return;
  }

  container.classList.toggle("stagger", animate);
  container.innerHTML = list
    .map((e, i) => {
      const initial = escapeHtml((e.title[0] || "?").toUpperCase());
      const sub = escapeHtml(e.email || e.username || e.url || categoryLabel(e.category));
      const fav = e.favorite ? `<span class="fav-ico">${ico("star")}<span class="sr-only">Favorito: </span></span>` : "";
      const twofa = e.hasTotp ? `<span class="badge-2fa">2FA</span>` : "";
      const active = e.id === state.selectedId ? "active" : "";
      return `
        <button class="entry-row ${active}" data-id="${e.id}" style="--i:${Math.min(i, 12)}" type="button">
          <div class="entry-avatar">${initial}</div>
          <div class="entry-meta">
            <div class="entry-title-row">
              <span class="entry-title">${fav}${escapeHtml(e.title)}</span>
              ${twofa}
            </div>
            <div class="entry-sub">${sub}</div>
          </div>
        </button>`;
    })
    .join("");

  container.querySelectorAll(".entry-row").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.selectedId = btn.dataset.id;
      state.showPassword = false;
      renderList();
      renderDetail();
    });
  });
}

// Updates only the TOTP widget so the detail card doesn't re-render every second.
function updateLiveTotp() {
  const live = state.entries.find((e) => e.id === state.selectedId)?.totpLive;
  const codeEl = $("live-totp-code");
  if (!live || !codeEl) return renderDetail();
  const formatted = formatCode(live.code);
  if (codeEl.textContent !== formatted) {
    codeEl.textContent = formatted;
    $("live-totp-spoken").textContent = spokenCode(live.code);
    replayAnim(codeEl);
    codeEl.classList.add("tick");
  }
  const ring = $("live-totp-ring");
  const circ = 2 * Math.PI * 16;
  ring.style.strokeDashoffset = circ * (1 - live.remaining / (live.period || 30));
  ring.closest(".totp-card").classList.toggle("low", live.remaining <= 5);
  $("live-totp-rem").textContent = `${live.remaining}s`;
}

function renderDetail() {
  const entry = state.entries.find((e) => e.id === state.selectedId);
  if (!entry) {
    state.renderedId = null;
    $("detail-empty-title").textContent = state.entries.length ? "Selecione uma credencial" : "Seu cofre está vazio";
    $("detail-empty").classList.remove("hidden");
    $("detail-card").classList.add("hidden");
    return;
  }

  $("detail-empty").classList.add("hidden");
  $("detail-card").classList.remove("hidden");
  if (state.renderedId !== entry.id) replayAnim($("detail-card"));
  state.renderedId = entry.id;

  const initial = escapeHtml((entry.title[0] || "?").toUpperCase());
  const pwDisplay = state.showPassword
    ? escapeHtml(entry.password)
    : `<span aria-hidden="true">••••••••••••</span><span class="sr-only">oculta</span>`;

  let totpHtml = "";
  if (entry.totpLive) {
    const c = entry.totpLive.code;
    const rem = entry.totpLive.remaining;
    const period = entry.totpLive.period || 30;
    const r = 16;
    const circ = 2 * Math.PI * r;
    const offset = circ * (1 - rem / period);
    totpHtml = `
      <div class="totp-card ${rem <= 5 ? "low" : ""}">
        <div>
          <div style="font-size:12px;color:var(--muted);font-weight:600;margin-bottom:4px;">Código 2FA</div>
          <div class="totp-code selectable" id="live-totp-code" aria-hidden="true">${escapeHtml(formatCode(c))}</div>
          <span id="live-totp-spoken" class="sr-only">${spokenCode(c)}</span>
        </div>
        <div class="totp-ring-wrap">
          <svg class="totp-ring" aria-hidden="true" viewBox="0 0 40 40">
            <circle class="bg" cx="20" cy="20" r="${r}"></circle>
            <circle id="live-totp-ring" class="fg" cx="20" cy="20" r="${r}" stroke-dasharray="${circ}" stroke-dashoffset="${offset}"></circle>
          </svg>
          <span id="live-totp-rem" class="num muted" style="min-width:28px;">${rem}s</span>
          <button id="btn-entry-qr" class="btn-ghost btn-sm" type="button">${ico("qr")}QR code</button>
          <button id="btn-copy-totp" class="btn-primary btn-sm" type="button">Copiar 2FA</button>
        </div>
      </div>`;
  }

  const rows = [];
  if (entry.email) {
    rows.push(`
      <div class="info-row">
        <span class="info-label">E-mail</span>
        <span class="info-val selectable">${escapeHtml(entry.email)}</span>
        <button class="btn-ghost btn-sm copy-btn" data-copy="${escapeHtml(entry.email)}" data-msg="E-mail copiado" aria-label="Copiar e-mail" type="button">Copiar</button>
      </div>`);
  }
  if (entry.username) {
    rows.push(`
      <div class="info-row">
        <span class="info-label">Usuário</span>
        <span class="info-val selectable">${escapeHtml(entry.username)}</span>
        <button class="btn-ghost btn-sm copy-btn" data-copy="${escapeHtml(entry.username)}" data-msg="Usuário copiado" aria-label="Copiar usuário" type="button">Copiar</button>
      </div>`);
  }
  if (entry.password) {
    rows.push(`
      <div class="info-row">
        <span class="info-label">Senha</span>
        <span class="info-val mono selectable">${pwDisplay}</span>
        <span class="muted" style="font-size:11.5px;">${Math.round(entry.entropyBits)} bits · ${escapeHtml(entry.strength)}</span>
        <button id="btn-toggle-detail-pw" class="btn-ghost btn-sm" type="button">${state.showPassword ? "Ocultar" : "Mostrar"}</button>
        <button class="btn-ghost btn-sm copy-btn" data-copy="${escapeHtml(entry.password)}" data-msg="Senha copiada" aria-label="Copiar senha" type="button">Copiar</button>
      </div>`);
  }
  if (entry.url) {
    rows.push(`
      <div class="info-row">
        <span class="info-label">URL</span>
        <span class="info-val selectable">${escapeHtml(entry.url)}</span>
        <button class="btn-ghost btn-sm copy-btn" data-copy="${escapeHtml(entry.url)}" data-msg="URL copiada" aria-label="Copiar URL" type="button">Copiar</button>
      </div>`);
  }

  const tagsHtml = entry.tags.length
    ? `<div class="tag-list">${entry.tags.map((t) => `<span class="tag">#${escapeHtml(t)}</span>`).join("")}</div>`
    : "";

  const notesHtml = entry.notes
    ? `<div><div class="info-label" style="margin-bottom:6px;">Notas</div><div class="notes-box selectable">${escapeHtml(entry.notes)}</div></div>`
    : "";

  const historyHtml = entry.passwordHistory.length
    ? `<details style="font-size:13px;color:var(--muted);">
         <summary style="cursor:pointer;">Histórico de senhas (${entry.passwordHistory.length})</summary>
         <div class="info-group" style="margin-top:8px;">
           ${entry.passwordHistory
             .map(
               (h) => `
               <div class="info-row">
                 <span class="info-label num">${escapeHtml(h.changedAt)}</span>
                 <span class="info-val mono">••••••••</span>
                 <button class="btn-ghost btn-sm copy-btn" data-copy="${escapeHtml(h.password)}" data-msg="Senha anterior copiada" aria-label="Copiar senha anterior" type="button">Copiar</button>
               </div>`
             )
             .join("")}
         </div>
       </details>`
    : "";

  $("detail-card").innerHTML = `
    <div class="detail-head">
      <div class="detail-head-left">
        <div class="detail-avatar">${initial}</div>
        <div>
          <h2>${escapeHtml(entry.title)}</h2>
          <span class="muted" style="font-size:12.5px;">${escapeHtml(categoryLabel(entry.category))} · Atualizado em ${escapeHtml(entry.updatedAt)}</span>
        </div>
      </div>
      <div class="detail-actions">
        <button id="btn-fav-entry" class="btn-ghost btn-sm" type="button">${ico("star")}${entry.favorite ? "Favorito" : "Favoritar"}</button>
        <button id="btn-edit-entry" class="btn-ghost btn-sm" type="button">${ico("edit")}Editar</button>
        <button id="btn-del-entry" class="btn-danger btn-sm" type="button">${ico("trash")}Excluir</button>
      </div>
    </div>

    ${totpHtml}
    ${rows.length ? `<div class="info-group">${rows.join("")}</div>` : ""}
    ${tagsHtml}
    ${notesHtml}
    ${historyHtml}
  `;

  $("btn-toggle-detail-pw")?.addEventListener("click", () => {
    state.showPassword = !state.showPassword;
    renderDetail();
  });

  $("btn-copy-totp")?.addEventListener("click", () => {
    const live = state.entries.find((e) => e.id === entry.id)?.totpLive ?? entry.totpLive;
    copy($("btn-copy-totp"), live.code, "Código 2FA copiado");
  });

  $("btn-entry-qr")?.addEventListener("click", async () => {
    let setup;
    try {
      setup = await invoke("get_entry_totp_qr", { id: entry.id });
    } catch (err) {
      showToast(String(err));
      return;
    }
    const body = $("twofa-body");
    $("twofa-title").textContent = "Código 2FA em outro aparelho";
    openModal("modal-2fa");
    body.innerHTML = `
      <p class="muted" style="font-size:13px;">Escaneie este QR code no seu autenticador para adicionar <b>${escapeHtml(entry.title)}</b>:</p>
      <div class="qr-box">${setup.qrSvg}</div>
      <div class="field">
        <label for="entry-2fa-sec">Segredo</label>
        <div class="input-group">
          <input id="entry-2fa-sec" type="text" value="${escapeHtml(setup.secret)}" readonly class="selectable mono" />
          <button id="btn-copy-entry-sec" class="btn-ghost btn-sm" type="button">Copiar</button>
        </div>
      </div>
      <div class="modal-foot">
        <button class="btn-primary modal-close" data-close="modal-2fa" type="button">Fechar</button>
      </div>`;
    $("btn-copy-entry-sec").addEventListener("click", () =>
      copy($("btn-copy-entry-sec"), setup.secret, "Segredo copiado")
    );
    body.querySelector(".modal-close")?.addEventListener("click", () => {
      closeModal("modal-2fa");
    });
  });

  $("detail-card").querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", () => copy(btn, btn.dataset.copy, btn.dataset.msg));
  });

  $("btn-fav-entry")?.addEventListener("click", async () => {
    await invoke("toggle_favorite", { id: entry.id });
    await loadDashboard();
  });

  $("btn-edit-entry")?.addEventListener("click", () => openEntryModal(entry));

  $("btn-del-entry")?.addEventListener("click", () => {
    $("delete-title").textContent = `Excluir “${entry.title}”?`;
    $("btn-confirm-delete").textContent = `Excluir ${entry.title}`;
    $("btn-confirm-delete").onclick = () => deleteEntry(entry.id);
    openModal("modal-delete");
  });
}

async function deleteEntry(id) {
  await busy($("btn-confirm-delete"), async () => {
    try {
      await invoke("delete_entry", { id });
    } catch (err) {
      showToast(String(err));
      return;
    }
    closeModal("modal-delete");
    $("detail-card").classList.add("leaving");
    await sleep(220);
    $("detail-card").classList.remove("leaving");
    state.selectedId = null;
    await loadDashboard();
    showToast("Credencial excluída.");
  });
}

// Fields each category asks for; the others wait in "Mais campos".
const CATEGORY_FIELDS = {
  Login: ["email", "username", "password", "url", "tags", "totp", "notes"],
  Email: ["email", "password", "url", "tags", "totp", "notes"],
  Card: ["password", "tags", "notes"],
  "API Key": ["username", "password", "url", "tags", "notes"],
  Note: ["tags", "notes"],
  Other: ["email", "username", "password", "url", "tags", "totp", "notes"],
};
const ENTRY_FIELDS = CATEGORY_FIELDS.Other;

function layoutEntryFields() {
  const used = CATEGORY_FIELDS[$("ef-category").value] ?? ENTRY_FIELDS;
  let extras = 0;
  let filled = false;
  ENTRY_FIELDS.forEach((name) => {
    const field = document.querySelector(`#entry-form [data-field="${name}"]`);
    const extra = !used.includes(name);
    $(extra ? "ef-more-body" : "ef-main").append(field);
    if (!extra) return;
    extras += 1;
    filled ||= Boolean(field.querySelector("input, textarea").value);
  });
  $("ef-more").classList.toggle("hidden", extras === 0);
  $("ef-more").open = filled; // never hide data that is already there
}

function openEntryModal(entry = null) {
  $("modal-entry-title").innerHTML = entry ? `${ico("edit")}Editar credencial` : `${ico("plus")}Nova credencial`;
  $("ef-id").value = entry?.id ?? "";
  $("ef-title").value = entry?.title ?? "";
  $("ef-category").value = entry?.category ?? "Login";
  syncSelect($("ef-category"));
  $("ef-email").value = entry?.email ?? "";
  $("ef-username").value = entry?.username ?? "";
  $("ef-password").value = entry?.password ?? "";
  setPwVisible("ef-password", false);
  $("ef-url").value = entry?.url ?? "";
  $("ef-tags").value = entry?.tags?.join(", ") ?? "";
  $("ef-totp").value = entry?.totpSecret ?? "";
  $("ef-notes").value = entry?.notes ?? "";
  $("ef-favorite").checked = Boolean(entry?.favorite);
  clearError("ef-error");
  layoutEntryFields();
  openModal("modal-entry");
  $("ef-title").focus();
}

async function refreshGenerator() {
  const res = await invoke("generate_password_cmd", {
    length: Number($("gen-len").value),
    uppercase: $("gen-upper").checked,
    lowercase: $("gen-lower").checked,
    digits: $("gen-digits").checked,
    symbols: $("gen-symbols").checked,
    excludeAmbiguous: $("gen-ambig").checked,
  });
  $("gen-output").textContent = res.password;
  $("gen-strength").textContent = `Entropia: ${Math.round(res.entropyBits)} bits · ${res.strength}`;
}

function showDisable2fa() {
  $("twofa-title").textContent = "Desligar o 2FA do cofre?";
  $("twofa-body").innerHTML = `
    <form id="disable-2fa-form" class="auth-form">
      <p class="muted">O cofre vai abrir só com a senha mestra${state.vaultStatus.requiresKeyfile ? " e o arquivo-chave" : ""}. Os códigos de recuperação deixam de valer.</p>
      <label class="field">
        <span>Código 2FA atual</span>
        <input id="disable-2fa-code" class="mono" type="text" placeholder="000000 ou ABCD-EFGH-IJKL" autocomplete="one-time-code" required />
      </label>
      <div id="disable-2fa-err" class="form-error hidden" role="alert"></div>
      <div class="modal-foot">
        <button id="btn-cancel-disable" class="btn-ghost" type="button">Cancelar</button>
        <button class="btn-danger" type="submit">Desligar 2FA</button>
      </div>
    </form>`;
  $("btn-cancel-disable").addEventListener("click", () => closeModal("modal-2fa"));
  $("disable-2fa-form").addEventListener("submit", (e) => {
    e.preventDefault();
    busy(e.target.querySelector('[type="submit"]'), async () => {
      clearError("disable-2fa-err");
      try {
        await invoke("disable_2fa", { code: $("disable-2fa-code").value });
      } catch (err) {
        showError("disable-2fa-err", err, $("disable-2fa-code"));
        return;
      }
      closeModal("modal-2fa");
      await loadDashboard();
      showToast("2FA do cofre desligado.");
    });
  });
  $("disable-2fa-code").focus();
}

async function open2faModal() {
  const body = $("twofa-body");
  $("twofa-title").textContent = "2FA do cofre";
  if (state.vaultStatus?.vault2faEnabled) {
    body.innerHTML = `
      <p>O 2FA do cofre está <b>ligado</b>. Para abrir, o app pede a senha mestra e um código 2FA.</p>
      <p class="muted" style="font-size:13px;">Códigos de recuperação restantes: <b>${state.vaultStatus.recoveryCodesRemaining}</b></p>
      <div class="modal-foot">
        <button id="btn-disable-2fa" class="btn-danger" type="button">Desligar 2FA</button>
      </div>`;
    $("btn-disable-2fa").addEventListener("click", showDisable2fa);
    openModal("modal-2fa");
    return;
  }

  const setup = await invoke("begin_enable_2fa");
  openModal("modal-2fa");
  body.innerHTML = `
    <p class="muted" style="font-size:13px;">Escaneie o QR code no seu autenticador (Google Authenticator, Aegis, Ente Auth etc.):</p>
    <div class="qr-box">${setup.qrSvg}</div>
    <div class="field">
      <label for="vault-2fa-sec">Ou digite o segredo</label>
      <div class="input-group">
        <input id="vault-2fa-sec" type="text" value="${escapeHtml(setup.secret)}" readonly class="selectable mono" />
        <button id="btn-copy-2fa-sec" class="btn-ghost btn-sm" type="button">Copiar</button>
      </div>
    </div>
    <label class="field">
      <span>Digite o código de 6 dígitos para confirmar</span>
      <input id="confirm-2fa-code" class="mono" type="text" placeholder="000000" maxlength="6" />
    </label>
    <div id="twofa-err" class="form-error hidden" role="alert"></div>
    <div class="modal-foot">
      <button id="btn-confirm-2fa" class="btn-primary" type="button">Ativar 2FA</button>
    </div>`;

  $("btn-copy-2fa-sec").addEventListener("click", () =>
    copy($("btn-copy-2fa-sec"), setup.secret, "Segredo copiado")
  );

  $("btn-confirm-2fa").addEventListener("click", () => busy($("btn-confirm-2fa"), async () => {
    try {
      const codes = await invoke("confirm_enable_2fa", { code: $("confirm-2fa-code").value });
      body.innerHTML = `
        <div class="badge-info">${ico("check")}2FA ligado. Guarde estes códigos de recuperação: cada um vale uma vez e eles não aparecem de novo.</div>
        <div class="recovery-grid selectable">${codes.map((c) => `<div>${escapeHtml(c)}</div>`).join("")}</div>
        <div class="modal-foot">
          <button id="btn-2fa-done" class="btn-primary" type="button">Concluir</button>
        </div>`;
      $("btn-2fa-done").addEventListener("click", () => closeModal("modal-2fa"));
      $("btn-2fa-done").focus();
      await loadDashboard();
    } catch (err) {
      showError("twofa-err", err, $("confirm-2fa-code"));
    }
  }));
}

// ---------- New version notice ----------
const UPDATE_KEY = "checkUpdates";

async function checkUpdate() {
  const buttons = document.querySelectorAll(".update-btn");
  buttons.forEach((b) => b.classList.add("hidden"));
  if (!$("update-toggle").checked) return;
  const version = await invoke("check_update").catch(() => null);
  if (!version || !$("update-toggle").checked) return;
  buttons.forEach((b) => {
    b.textContent = `Baixar versão ${version}`;
    b.classList.remove("hidden");
  });
}

// ---------- Wire up events ----------
document.addEventListener("DOMContentLoaded", async () => {
  enhanceSelect($("ef-category"));
  ["mousedown", "keydown", "mousemove"].forEach((ev) =>
    window.addEventListener(ev, bumpActivity, { passive: true })
  );

  // Password visibility toggles
  document.querySelectorAll(".toggle-pw").forEach((btn) => {
    btn.addEventListener("click", () => setPwVisible(btn.dataset.target, $(btn.dataset.target).type === "password"));
  });

  // Modal close buttons
  document.querySelectorAll(".modal-close").forEach((btn) => {
    btn.addEventListener("click", () => closeModal(btn.dataset.close));
  });

  document.querySelectorAll("dialog").forEach((el) => {
    el.addEventListener("cancel", (e) => {
      e.preventDefault(); // Esc: close through closeModal so the exit animation plays
      closeModal(el.id);
    });
    el.addEventListener("close", () => {
      el.classList.remove("closing");
      document.body.append($("toast"));
      $(el.dataset.opener)?.focus(); // by id: the opener may have been re-rendered
    });
  });

  $("update-toggle").checked = localStorage.getItem(UPDATE_KEY) !== "off";
  $("update-toggle").addEventListener("change", (e) => {
    localStorage.setItem(UPDATE_KEY, e.target.checked ? "on" : "off");
    checkUpdate();
  });
  document.querySelectorAll(".update-btn").forEach((b) =>
    b.addEventListener("click", () => invoke("open_download_page").catch((err) => showToast(String(err))))
  );
  checkUpdate();

  $("ef-category").addEventListener("change", layoutEntryFields);
  // A field that fails validation inside the closed "Mais campos" must be reachable.
  $("ef-more").addEventListener("invalid", () => ($("ef-more").open = true), true);

  $("create-pw").addEventListener("input", async () => {
    const password = $("create-pw").value;
    const text = password ? await invoke("password_strength", { password }) : "";
    if ($("create-pw").value === password) $("create-strength").textContent = text;
  });

  // Switch vault
  $("btn-switch-vault").addEventListener("click", async () => {
    const selected = await dialog.open({
      filters: [{ name: "Byte Vault", extensions: ["bvlt"] }],
    });
    if (selected) {
      await invoke("set_vault_path", { path: selected });
      await refreshAuthScreen();
    }
  });

  $("btn-create-kf-browse").addEventListener("click", async () => {
    const selected = await dialog.save({ defaultPath: "vault.key" });
    if (selected) $("create-keyfile").value = selected;
  });

  $("btn-unlock-kf-browse").addEventListener("click", async () => {
    const selected = await dialog.open({ multiple: false });
    if (selected) $("unlock-keyfile").value = selected;
  });

  // Create vault submit
  $("create-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const pw = $("create-pw").value;
    const confirm = $("create-pw-confirm").value;
    if (pw !== confirm) {
      showError("create-error", "As senhas não conferem.", $("create-pw-confirm"));
      return;
    }
    const btn = e.submitter ?? $("create-form").querySelector('[type="submit"]');
    await busy(btn, async () => { try {
      clearError("create-error");
      $("auth-view").classList.add("working");
      const setup2fa = $("create-enable-2fa").checked;
      await invoke("create_vault", {
        password: pw,
        keyfilePath: $("create-keyfile").value || null,
      });
      $("create-pw").value = "";
      $("create-pw-confirm").value = "";
      await leaveView("auth-view");
      await refreshAuthScreen();
      showToast("Cofre criado.");
      if (setup2fa) {
        await open2faModal();
      }
    } catch (err) {
      showError("create-error", err);
    } finally {
      $("auth-view").classList.remove("working");
    } }, "Criando cofre");
  });

  // Unlock vault submit
  $("unlock-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = e.submitter ?? $("unlock-form").querySelector('[type="submit"]');
    await busy(btn, async () => { try {
      clearError("unlock-error");
      $("auth-view").classList.add("working");
      const res = await invoke("unlock_vault", {
        password: $("unlock-pw").value,
        keyfilePath: $("unlock-keyfile").value || null,
        totpCode: $("unlock-2fa").value || null,
      });
      if (res.status === "needs_2fa") {
        $("unlock-2fa-group").classList.remove("hidden");
        $("unlock-2fa").focus();
        return;
      }
      $("unlock-pw").value = "";
      $("unlock-2fa").value = "";
      await leaveView("auth-view");
      await refreshAuthScreen();
    } catch (err) {
      const msg = String(err);
      const field = msg.startsWith("Senha") ? "unlock-pw" : msg.includes("2FA") ? "unlock-2fa" : "unlock-keyfile";
      showError("unlock-error", msg, $(field));
      replayAnim($("unlock-form"));
      $("unlock-form").classList.add("shake");
      setTimeout(() => $("unlock-form").classList.remove("shake"), 450);
    } finally {
      $("auth-view").classList.remove("working");
    } }, "Abrindo cofre");
  });

  // Sidebar filters
  document.querySelectorAll(".nav-item[data-filter]").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-item[data-filter]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.filter = btn.dataset.filter;
      renderList();
    });
  });

  $("search-input").addEventListener("input", (e) => {
    state.search = e.target.value;
    renderList();
  });

  $("btn-new-entry").addEventListener("click", () => openEntryModal());
  $("btn-lock").addEventListener("click", () => busy($("btn-lock"), async () => {
    await invoke("lock_vault");
    await leaveView("app-view");
    await refreshAuthScreen();
  }));

  // Entry modal save
  $("entry-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const tags = $("ef-tags")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    await busy(e.submitter ?? $("entry-form").querySelector('[type="submit"]'), async () => { try {
      const saved = await invoke("save_entry", {
        input: {
          id: $("ef-id").value || null,
          title: $("ef-title").value,
          category: $("ef-category").value,
          email: $("ef-email").value || null,
          username: $("ef-username").value || null,
          password: $("ef-password").value,
          url: $("ef-url").value || null,
          totp: $("ef-totp").value || null,
          tags,
          notes: $("ef-notes").value || null,
          favorite: $("ef-favorite").checked,
        },
      });
      closeModal("modal-entry");
      state.selectedId = saved.id;
      await loadDashboard();
      showToast("Credencial salva.");
    } catch (err) {
      showError("ef-error", err);
    } });
  });

  $("btn-ef-gen").addEventListener("click", async () => {
    const res = await invoke("generate_password_cmd", {
      length: 20,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
      excludeAmbiguous: false,
    });
    $("ef-password").value = res.password;
    setPwVisible("ef-password", true);
  });

  // Generator modal
  $("nav-generator").addEventListener("click", async () => {
    await refreshGenerator();
    openModal("modal-gen");
  });
  $("gen-len").addEventListener("input", () => {
    $("gen-len-val").textContent = $("gen-len").value;
    refreshGenerator();
  });
  ["gen-upper", "gen-lower", "gen-digits", "gen-symbols", "gen-ambig"].forEach((id) =>
    $(id).addEventListener("change", refreshGenerator)
  );
  $("btn-gen-regen").addEventListener("click", refreshGenerator);
  $("btn-gen-copy").addEventListener("click", () =>
    copy($("btn-gen-copy"), $("gen-output").textContent, "Senha copiada")
  );

  // Vault 2FA modal
  $("nav-2fa").addEventListener("click", open2faModal);

  // Live TOTP + Auto-lock ticker (every 1s)
  setInterval(async () => {
    if (!state.vaultStatus?.unlocked) return;
    const elapsed = Date.now() - state.lastActivity;
    const remMs = Math.max(0, AUTO_LOCK_MS - elapsed);
    const secs = Math.floor(remMs / 1000);
    $("auto-lock-label").textContent = `Auto-bloqueio ${String(Math.floor(secs / 60)).padStart(2, "0")}:${String(secs % 60).padStart(2, "0")}`;
    if (remMs === 0) {
      await invoke("lock_vault");
      await leaveView("app-view");
      await refreshAuthScreen();
      showToast("Cofre bloqueado: 5 minutos sem uso.");
      return;
    }
    const sel = state.entries.find((e) => e.id === state.selectedId);
    if (sel?.hasTotp) {
      state.entries = await invoke("list_entries");
      updateLiveTotp();
    }
  }, 1000);

  await refreshAuthScreen();
  $("splash").classList.add("done");
  setTimeout(() => $("splash").remove(), 600);
});

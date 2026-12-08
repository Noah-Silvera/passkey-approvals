// HTML for the approval pages: override (guard) and enrol (passkey), plus the inbox.
// One layout() and one shared client helper keep the pages' browser code from drifting apart.

export const escapeHtml = (s) => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

// Light palette with a prefers-color-scheme dark counterpart.
const CSS = `:root { --bg: #f4f6fb; --surface: #ffffff; --border: #dde2ef; --text: #1a1d2e; --muted: #5c6480; --accent: #2563eb; --green: #16a34a; --red: #dc2626; --yellow: #b45309; --code-bg: #eef1f8; --add-bg: rgba(22,163,74,0.14); --del-bg: rgba(220,38,38,0.12); }
@media (prefers-color-scheme: dark) { :root { --bg: #11131d; --surface: #1a1d2e; --border: #2c3150; --text: #e6e9f5; --muted: #98a0c0; --accent: #6b95f5; --green: #4ade80; --red: #f87171; --yellow: #fbbf24; --code-bg: #232743; --add-bg: rgba(74,222,128,0.16); --del-bg: rgba(248,113,113,0.16); } }
* { box-sizing: border-box; }
body { margin: 0; padding: 16px; background: var(--bg); color: var(--text); font: 16px/1.5 system-ui, sans-serif; }
main { max-width: 760px; margin: 0 auto; display: flex; flex-direction: column; gap: 12px; }
h1 { font-size: 1.3rem; margin: 0; }
p { margin: 0 0 8px; }
.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; }
.banner { background: var(--red); color: #fff; border-radius: 10px; padding: 12px 14px; font-weight: 600; }
.header dl { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; margin: 8px 0 0; }
.header dt { color: var(--muted); }
.header dd { margin: 0; overflow-wrap: anywhere; }
.badge { display: inline-block; padding: 2px 10px; border-radius: 999px; background: var(--accent); color: #fff; font-size: .85rem; font-weight: 600; }
.fp { font-family: ui-monospace, monospace; letter-spacing: .05em; }
code, pre { background: var(--code-bg); border-radius: 6px; font: 14px/1.45 ui-monospace, monospace; }
code { padding: 1px 5px; }
pre { margin: 0; padding: 10px; white-space: pre-wrap; overflow-wrap: anywhere; }
.scroll { max-height: 50vh; overflow: auto; background: var(--code-bg); border-radius: 6px; padding: 6px 0; font: 14px/1.45 ui-monospace, monospace; }
.scroll pre { background: none; }
.line { display: block; padding-right: 10px; white-space: pre-wrap; overflow-wrap: anywhere; }
.ln { display: inline-block; min-width: 3.2em; padding-right: 8px; text-align: right; color: var(--muted); user-select: none; }
.add { background: var(--add-bg); }
.del { background: var(--del-bg); }
.hunk { color: var(--accent); }
details summary { min-height: 44px; display: flex; align-items: center; cursor: pointer; color: var(--accent); }
.actions { display: flex; flex-wrap: wrap; gap: 10px; }
button, input { min-height: 44px; padding: 0 18px; border-radius: 8px; border: 1px solid var(--border); font: inherit; background: var(--surface); color: var(--text); }
input { flex: 1; min-width: 12em; }
button.primary { background: var(--accent); border-color: var(--accent); color: #fff; font-weight: 600; flex: 1; }
button.danger { color: var(--red); border-color: var(--red); }
button:disabled { opacity: .5; cursor: not-allowed; }
.hint { color: var(--muted); font-size: .9rem; }
.panel { border-radius: 10px; padding: 12px 14px; font-weight: 600; border: 1px solid; overflow-wrap: anywhere; }
.panel.ok { color: var(--green); border-color: var(--green); background: var(--add-bg); }
.panel.bad { color: var(--red); border-color: var(--red); background: var(--del-bg); }
ul.inbox { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
.inbox a { display: block; min-height: 44px; color: var(--text); text-decoration: none; overflow-wrap: anywhere; }
.inbox p { margin: 4px 0 0; }
[hidden] { display: none !important; }`;

// base64url helpers every page's script uses; emitted once per page by layout().
const CLIENT_HELPERS = `const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
const raw = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));`;

export function layout({ title, body, script = '' }) {
  return `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
${CSS}
</style>
<main>
<h1>${escapeHtml(title)}</h1>
${body}
</main>
<script>
${CLIENT_HELPERS}
${script}
</script>`;
}

// First 4 groups of 4 hex chars of the challenge: the owner matches it against the digest in the agent's link text.
export function fingerprint(challenge) {
  const hex = Buffer.from(String(challenge), 'base64url').toString('hex');
  return (hex.slice(0, 16).match(/.{4}/g) ?? []).join(' ');
}

// Styled replacement for the old text/plain 409: why there is nothing to approve.
export function refusalPage(message) {
  return layout({
    title: 'Nothing to approve',
    body: `<h1>Nothing to approve</h1><div class="panel bad">Nothing to approve: ${escapeHtml(message)}</div>`,
  });
}

function headerCard({ kind, sessionName, createdAt, challenge }) {
  const row = (label, value) => (value ? `<dt>${label}</dt><dd>${escapeHtml(value)}</dd>` : '');
  return `<section class="card header"><span class="badge">${escapeHtml(kind)}</span>
<dl>${row('Session', sessionName)}${row('Filed', createdAt)}<dt>Expires in</dt><dd id="left"></dd><dt>Digest</dt><dd class="fp">${escapeHtml(fingerprint(challenge))}</dd></dl></section>`;
}

const countdown = (expires) => `const expires = ${JSON.stringify(Number(expires) || 0)};
const tick = () => { const s = Math.max(0, expires - Math.floor(Date.now() / 1000)); document.getElementById('left').textContent = s ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : 'Expired'; };
tick(); setInterval(tick, 1000);`;

// Button wiring shared by the approval pages. Approve stays disabled until #scroller is scrolled to its end, only one
// assertion is in flight at a time, and the result panel replaces the buttons. Reject is a plain POST with no
// passkey: it can only deny.
function actions({ approveUrl, rejectUrl, challenge, rpId, doneLabel }) {
  return `const btn = document.getElementById('approve'), rej = document.getElementById('reject');
const scroller = document.getElementById('scroller'), box = document.getElementById('result');
const show = (ok, text) => { document.getElementById('actions').hidden = true; document.getElementById('hint').hidden = true; box.className = ok ? 'panel ok' : 'panel bad'; box.textContent = text; box.hidden = false; };
const atEnd = () => scroller.scrollHeight - scroller.scrollTop - scroller.clientHeight <= 4;
const unlock = () => { if (atEnd()) { btn.disabled = false; document.getElementById('hint').hidden = true; } };
scroller.addEventListener('scroll', unlock);
unlock();
btn.onclick = async () => {
  btn.disabled = true; rej.disabled = true;
  try {
    const cred = await navigator.credentials.get({ publicKey: { challenge: raw(${JSON.stringify(challenge)}), rpId: ${JSON.stringify(rpId)}, userVerification: 'required' } });
    const r = cred.response;
    const res = await fetch('${approveUrl}', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: b64u(cred.rawId), clientDataJSON: b64u(r.clientDataJSON), authenticatorData: b64u(r.authenticatorData), signature: b64u(r.signature) }) });
    const out = await res.json();
    show(res.ok, (res.ok ? '${doneLabel}: ' : 'Refused: ') + out.message);
  } catch (e) { show(false, 'Refused: ' + e); }
};
rej.onclick = async () => {
  btn.disabled = true; rej.disabled = true;
  try {
    const res = await fetch('${rejectUrl}', { method: 'POST' });
    show(false, (res.ok ? 'Rejected: ' : 'Not rejected: ') + (await res.json()).message);
  } catch (e) { show(false, 'Not rejected: ' + e); }
};`;
}

const BUTTONS = `<p class="hint" id="hint">Scroll to the end of the content to enable Approve.</p>
<div class="actions" id="actions"><button id="approve" class="primary" disabled>Approve with passkey</button><button id="reject" class="danger">Reject</button></div>
<div id="result" hidden></div>`;

export function overridePage({ nonce, challenge, cmd, reason, guard, session_name, expires, created_at }, rpId) {
  const filed = Number(created_at) ? new Date(Number(created_at) * 1000).toISOString() : '';
  return layout({
    title: 'Approve guard override',
    body: `${headerCard({ kind: 'Guard override', sessionName: session_name, createdAt: filed, challenge })}
<section class="card"><p>Guard: <code>${escapeHtml(guard ?? '')}</code></p><p>Why blocked: ${escapeHtml(reason ?? '')}</p>
<p>Command (one run of exactly this):</p>
<div class="scroll" id="scroller"><pre>${escapeHtml(cmd)}</pre></div></section>
${BUTTONS}`,
    script: `${countdown(expires)}
${actions({ approveUrl: `/override/${encodeURIComponent(nonce)}`, rejectUrl: `/reject/override/${encodeURIComponent(nonce)}`, challenge, rpId, doneLabel: 'Approved' })}`,
  });
}

export function enrollPage(challenge, rpId) {
  return layout({
    title: 'Enrol approvals passkey',
    body: `<p>Enter the one-time code from the file <code>enroll-code</code> in the approval service state directory (readable by the service user only, valid 15 minutes).</p>
<input id="code" autocomplete="off" placeholder="enrolment code"> <button id="enroll">Enrol passkey</button><p id="result"></p>`,
    script: `const challenge = ${JSON.stringify(challenge)};
document.getElementById('enroll').onclick = async () => {
  const out = document.getElementById('result');
  try {
    const cred = await navigator.credentials.create({ publicKey: { challenge: raw(challenge), rp: { id: ${JSON.stringify(rpId)}, name: 'rule-toolkit-approvals' },
      user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'owner', displayName: 'Owner' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
      authenticatorSelection: { userVerification: 'required', residentKey: 'preferred' } } });
    const r = cred.response;
    const res = await fetch('/enroll', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: document.getElementById('code').value.trim(), id: b64u(cred.rawId), clientDataJSON: b64u(r.clientDataJSON),
        authenticatorData: b64u(r.getAuthenticatorData()), publicKey: b64u(r.getPublicKey()) }) });
    out.textContent = (await res.json()).message;
  } catch (e) { out.textContent = String(e); }
};`,
  });
}

// Inbox at GET /: the guard overrides waiting for the owner, newest first, each row linking to its approval page.
export function inboxPage(items, nowSec = 0) {
  const row = (i) => `<li class="card"><a href="/override/${encodeURIComponent(i.id)}"><span class="badge">Guard override</span> ${escapeHtml(i.title ?? '')}</a>
<p class="hint">${escapeHtml(i.sessionName ?? '')}${i.expires ? ` · expires in <span class="left" data-expires="${Number(i.expires)}">${Math.max(0, Number(i.expires) - nowSec)}s</span>` : ''}</p></li>`;
  return layout({
    title: 'Waiting for your approval',
    body: items.length ? `<ul class="inbox">${items.map(row).join('')}</ul>` : '<div class="panel ok">Nothing waiting</div>',
    script: `document.querySelectorAll('.left').forEach((el) => { const tick = () => { const s = Math.max(0, Number(el.dataset.expires) - Math.floor(Date.now() / 1000)); el.textContent = s ? Math.floor(s / 60) + 'm ' + (s % 60) + 's' : 'Expired'; }; tick(); setInterval(tick, 1000); });`,
  });
}

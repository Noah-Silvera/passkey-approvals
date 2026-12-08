// Passkey approver for guard overrides. A guard that blocks something the owner may still want mints a short-lived nonce
// record bound to the exact command; the owner approves it by signing a WebAuthn assertion whose challenge covers the
// nonce, command digest, session and expiry. The record binding a rendered page to its digest is single-use and expires
// after 15 minutes. An agent can file a block but cannot sign for it, so no chat message or file write approves anything.
import { createHash, createPublicKey, randomBytes, timingSafeEqual, verify } from 'node:crypto';
import {
  chmodSync, chownSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';
import { overridePage, enrollPage, refusalPage, inboxPage } from './pages.mjs';

const NONCE_TTL_MS = 15 * 60 * 1000;

const TOOLKIT_STATE = process.env.RULE_TOOLKIT_STATE_DIR || path.join(process.env.XDG_STATE_HOME || path.join(homedir(), '.local', 'state'), 'rule-toolkit');
export const DEFAULT_STATE_DIR = path.join(TOOLKIT_STATE, 'passkey');
const REQUEST_ID = /^[A-Za-z0-9-]{1,64}$/;
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;
const MAX_CODE_ATTEMPTS = 5;

const refuse = (message) => ({ status: 'refused', message });
const sha = (s) => createHash('sha256').update(s).digest();
const b64u = (buf) => Buffer.from(buf).toString('base64url');
const fromB64u = (s) => Buffer.from(String(s), 'base64url');

function readJson(file, fallback) {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonAtomic(file, data, mode = 0o600) {
  const tmp = `${file}.tmp`;
  writeFileSync(tmp, JSON.stringify(data, null, 2), { mode });
  renameSync(tmp, file);
}

// Returns null when the assertion is a valid, fresh user-verified signature by an enrolled credential over `challenge`.
function checkAssertion(assertion, { challenge, credentials, rpId, origin }) {
  if (!assertion || typeof assertion !== 'object') return 'no assertion';
  const credential = credentials.find(c => c.id === assertion.id);
  if (!credential) return 'unknown credential';
  const clientDataJSON = fromB64u(assertion.clientDataJSON);
  const authData = fromB64u(assertion.authenticatorData);
  let clientData;
  try {
    clientData = JSON.parse(clientDataJSON.toString('utf8'));
  } catch {
    return 'unreadable clientDataJSON';
  }
  if (clientData.type !== 'webauthn.get') return 'wrong assertion type';
  if (clientData.challenge !== challenge) return 'assertion is over a different digest';
  if (clientData.origin !== origin) return 'wrong origin';
  if (authData.length < 37 || !authData.subarray(0, 32).equals(sha(rpId))) return 'wrong relying party';
  if ((authData[32] & (FLAG_UP | FLAG_UV)) !== (FLAG_UP | FLAG_UV)) return 'user presence and verification are required';
  const counter = authData.readUInt32BE(33);
  if (counter !== 0 && counter <= credential.signCount) return 'signature counter did not advance (cloned authenticator?)';
  const signed = Buffer.concat([authData, sha(clientDataJSON)]);
  const key = createPublicKey({ key: Buffer.from(credential.publicKey, 'base64'), format: 'der', type: 'spki' });
  let valid = false;
  try {
    valid = verify('sha256', signed, key, fromB64u(assertion.signature));
  } catch { /* malformed signature */ }
  if (!valid) return 'bad signature';
  credential.signCount = counter;
  return null;
}

// Returns null when `registration` is a fresh user-verified WebAuthn registration over `challenge` whose attested
// credential id matches `registration.id`; the SPKI key comes from the browser's getPublicKey().
function checkRegistration(registration, { challenge, rpId, origin }) {
  if (!registration || typeof registration !== 'object') return 'no registration';
  let clientData;
  try {
    clientData = JSON.parse(fromB64u(registration.clientDataJSON).toString('utf8'));
  } catch {
    return 'unreadable clientDataJSON';
  }
  if (clientData.type !== 'webauthn.create') return 'wrong registration type';
  if (clientData.challenge !== challenge) return 'registration is over a different challenge';
  if (clientData.origin !== origin) return 'wrong origin';
  const authData = fromB64u(registration.authenticatorData);
  if (authData.length < 55 || !authData.subarray(0, 32).equals(sha(rpId))) return 'wrong relying party';
  if ((authData[32] & (FLAG_UP | FLAG_UV | FLAG_AT)) !== (FLAG_UP | FLAG_UV | FLAG_AT)) return 'user presence, verification and a credential are required';
  const idLength = authData.readUInt16BE(53);
  if (!authData.subarray(55, 55 + idLength).equals(fromB64u(registration.id))) return 'credential id does not match the attested one';
  try {
    const key = createPublicKey({ key: fromB64u(registration.publicKey), format: 'der', type: 'spki' });
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') return 'only ES256 passkeys are supported';
  } catch {
    return 'unreadable public key';
  }
  return null;
}

export const DEFAULT_OVERRIDE_DIR = path.join(TOOLKIT_STATE, 'override-nonces');
const OVERRIDE_NONCE = /^[0-9a-f]{6}$/;
const OVERRIDE_LAST_SECONDS = 30; // approval inside the last 30 s of the time gate is refused

// Refusal text for an override record that cannot be approved now, else null.
export function overrideProblem(record, nowSec, minRemaining = 0) {
  if (record.status !== 'pending') return `override is ${record.status}, not pending`;
  if (nowSec + minRemaining >= (record.expires ?? 0)) return 'override expired or about to expire; re-run the command for a fresh link';
  if (typeof record.cmd !== 'string' || sha(record.cmd).toString('hex') !== record.cmd_sha256) return 'the displayed command does not match the bound digest';
  return null;
}

export function createApprover({ stateDir = DEFAULT_STATE_DIR, rpId, origin, now = Date.now, overrideDir = DEFAULT_OVERRIDE_DIR, log = console.log }) {
  const recordsDir = path.join(stateDir, 'records');
  const credentialsFile = path.join(stateDir, 'credentials.json');
  const recordFile = (id) => path.join(recordsDir, `${id}.json`);
  const enrollFile = path.join(stateDir, 'enroll.json');
  const enrollCodeFile = path.join(stateDir, 'enroll-code');

  // Enrolment: one 15-minute, single-use code, written to a root-only file, gates adding a passkey. Once a credential
  // exists only root regenerating the code (startEnrollment({ regenerate: true })) re-opens it.
  function enrollRecord() {
    const record = readJson(enrollFile, null);
    if (!record) return null;
    if (now() - record.createdAt > NONCE_TTL_MS) {
      closeEnrollment();
      return null;
    }
    return record;
  }

  function closeEnrollment() {
    rmSync(enrollFile, { force: true });
    rmSync(enrollCodeFile, { force: true });
  }

  const codeMatches = (record, code) => typeof code === 'string' && code.length > 0
    && timingSafeEqual(sha(code), Buffer.from(record.codeHash, 'hex'));

  // Guard overrides: the daemon-minted nonce record (overrideDir) is what the owner approves.
  const overrideFile = (nonce) => path.join(overrideDir, `${nonce}.json`);
  const overridePrepared = (nonce) => path.join(recordsDir, `override-${nonce}.json`);
  const overrideChallenge = (r) => b64u(sha(`guard-override\0${r.nonce}\0${r.cmd_sha256}\0${r.session_id}\0${r.expires}`));
  // Returns the pending, unexpired record whose displayed command still hashes to the bound cmd_sha256, or a refusal.
  function loadOverride(nonce, minRemaining = 0) {
    if (!OVERRIDE_NONCE.test(String(nonce))) return refuse('bad override nonce');
    const record = readJson(overrideFile(nonce), null);
    if (!record) return refuse('unknown override nonce');
    const problem = overrideProblem(record, Math.floor(now() / 1000), minRemaining);
    if (problem) return refuse(problem);
    return { record };
  }

  function markOverrideApproved(nonce, record, approvedBy) {
    const file = overrideFile(nonce);
    const owner = statSync(file);
    writeJsonAtomic(file, { ...record, status: 'approved', approved_at: Math.floor(now() / 1000), approved_by: approvedBy }, 0o644);
    try {
      chownSync(file, owner.uid, owner.gid); // the daemon user must be able to mark it used
    } catch { /* not root (tests) */ }
    // Journal audit line (stdout -> journald): never the command, so the line is safe to read from any session.
    log(`override-approved nonce=${nonce} guard=${record.guard} approved_by=${approvedBy}`);
  }

  // Returns { prepared } for a live prepared-approval record, or a refusal (expired records are deleted).
  function loadPreparedOverride(nonce) {
    const prepared = readJson(overridePrepared(nonce), null);
    if (!prepared) return refuse('no prepared approval for this override; nothing was approved');
    if (now() - prepared.createdAt > NONCE_TTL_MS) {
      unlinkSync(overridePrepared(nonce));
      return refuse('approval record expired; nothing was approved');
    }
    return { prepared };
  }

  return {
    // Read-only inbox: pending guard overrides, newest first. Writes no prepare record.
    listPending() {
      let names = [];
      try {
        names = readdirSync(overrideDir);
      } catch { /* no override dir: nothing pending there */ }
      const overrides = names.filter(n => n.endsWith('.json') && OVERRIDE_NONCE.test(n.slice(0, -5)))
        .map(n => readJson(path.join(overrideDir, n), null))
        .filter(r => r && r.nonce && overrideProblem(r, Math.floor(now() / 1000)) === null)
        .map(r => ({ kind: 'override', id: r.nonce, title: r.guard, sessionName: r.session_name, filedAt: (Number(r.created_at) || 0) * 1000, expires: r.expires }));
      return overrides.sort((a, b) => b.filedAt - a.filedAt);
    },

    prepareOverride(nonce) {
      const loaded = loadOverride(nonce, OVERRIDE_LAST_SECONDS);
      if (loaded.status) return loaded;
      const { record } = loaded;
      const challenge = overrideChallenge(record);
      mkdirSync(recordsDir, { recursive: true, mode: 0o700 });
      writeJsonAtomic(overridePrepared(nonce), { challenge, createdAt: now() });
      return {
        status: 'ready', nonce, challenge, cmd: record.cmd, reason: record.reason, guard: record.guard,
        session_name: record.session_name, expires: record.expires, created_at: record.created_at,
      };
    },

    rejectOverride(nonce) {
      if (!OVERRIDE_NONCE.test(String(nonce))) return refuse('bad override nonce');
      const record = readJson(overrideFile(nonce), null);
      if (!record) return refuse('unknown override nonce');
      if (record.status !== 'pending') return refuse(`override is ${record.status}, not pending`);
      const file = overrideFile(nonce);
      const owner = statSync(file);
      writeJsonAtomic(file, { ...record, status: 'rejected', rejected_at: Math.floor(now() / 1000) }, 0o644);
      try {
        chownSync(file, owner.uid, owner.gid);
      } catch { /* not root (tests) */ }
      rmSync(overridePrepared(nonce), { force: true });
      log(`override-rejected nonce=${nonce} guard=${record.guard}`);
      return { status: 'rejected', message: `override ${nonce} rejected` };
    },

    approveOverride(nonce, assertion) {
      if (!OVERRIDE_NONCE.test(String(nonce))) return refuse('bad override nonce');
      const preparedLoad = loadPreparedOverride(nonce);
      if (preparedLoad.status) return preparedLoad;
      const { prepared } = preparedLoad;
      const loaded = loadOverride(nonce);
      if (loaded.status) return loaded;
      const { record } = loaded;
      if (overrideChallenge(record) !== prepared.challenge) {
        unlinkSync(overridePrepared(nonce));
        return refuse('the override changed after the page was rendered; nothing was approved');
      }
      const credentials = readJson(credentialsFile, []);
      const problem = checkAssertion(assertion, { challenge: prepared.challenge, credentials, rpId, origin });
      if (problem) return refuse(`${problem}; nothing was approved`);
      unlinkSync(overridePrepared(nonce));
      writeJsonAtomic(credentialsFile, credentials);
      markOverrideApproved(nonce, record, assertion.id);
      return { status: 'approved', message: `override ${nonce} approved for one run of the exact command` };
    },

    // Root-CLI fallback: no assertion; same pending/expiry/digest checks, expiry unchanged.
    approveOverrideAsRoot(nonce) {
      const loaded = loadOverride(nonce);
      if (loaded.status) return loaded;
      markOverrideApproved(nonce, loaded.record, 'root-cli');
      rmSync(overridePrepared(nonce), { force: true });
      return { status: 'approved', message: `override ${nonce} approved for one run of the exact command` };
    },

    startEnrollment({ regenerate = false } = {}) {
      if (readJson(credentialsFile, []).length > 0 && !regenerate) return refuse('a passkey is already enrolled; root must regenerate the enrolment code');
      mkdirSync(stateDir, { recursive: true, mode: 0o700 });
      const code = randomBytes(5).toString('hex');
      writeJsonAtomic(enrollFile, { codeHash: sha(code).toString('hex'), createdAt: now(), attempts: 0, addToExisting: regenerate });
      writeFileSync(enrollCodeFile, `${code}\n`, { mode: 0o600 });
      return { status: 'ready' };
    },

    // Issues the registration challenge for the /enroll page; nothing is issued unless enrolment is open.
    enrollChallenge() {
      const record = enrollRecord();
      if (!record) return refuse('enrolment is closed; root must regenerate the enrolment code');
      const challenge = b64u(randomBytes(32));
      writeJsonAtomic(enrollFile, { ...record, challenge });
      return { status: 'ready', challenge };
    },

    enroll(code, registration) {
      const record = enrollRecord();
      if (!record) return refuse('enrolment is closed; root must regenerate the enrolment code');
      if (!codeMatches(record, code)) {
        if (record.attempts + 1 >= MAX_CODE_ATTEMPTS) closeEnrollment();
        else writeJsonAtomic(enrollFile, { ...record, attempts: record.attempts + 1 });
        return refuse('wrong enrolment code');
      }
      if (!record.challenge) return refuse('load the enrolment page first to get a challenge');
      const problem = checkRegistration(registration, { challenge: record.challenge, rpId, origin });
      if (problem) return refuse(`${problem}; nothing was stored`);
      const credentials = record.addToExisting ? readJson(credentialsFile, []) : [];
      credentials.push({ id: registration.id, publicKey: fromB64u(registration.publicKey).toString('base64'), signCount: 0 });
      writeJsonAtomic(credentialsFile, credentials);
      closeEnrollment();
      return { status: 'enrolled', message: 'passkey enrolled' };
    },

  };
}

export { overridePage, enrollPage, inboxPage };

const MAX_BODY_BYTES = 64 * 1024;
const TOO_LARGE = Symbol('too-large');

// Per-response CSP: only this response's inline script and style run, nothing loads from elsewhere, no framing.
const securityHeaders = (nonce) => ({
  'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`,
  'Cache-Control': 'no-store',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
});

// Page data is HTML-escaped, so a literal <script> or <style> opener can only be the layout's own.
const withNonce = (html, nonce) => html.replace(/<(script|style)>/g, `<$1 nonce="${nonce}">`);

// HTTP face: GET /override/<nonce> renders the approval page, POST /override/<nonce> takes the assertion JSON; POST /reject/override/<nonce> denies; GET/POST /enroll adds a passkey; GET / lists what is waiting.
export function createHandler(approver, rpId) {
  return async (req, res) => {
    const pathname = new URL(req.url, 'http://x').pathname;
    const cspNonce = randomBytes(16).toString('base64url');
    const reply = (code, type, body) => {
      const html = type === 'text/html' ? withNonce(body, cspNonce) : body;
      res.writeHead(code, { 'Content-Type': type, ...securityHeaders(cspNonce) });
      res.end(html);
    };
    const readBody = async () => {
      let body = '';
      for await (const chunk of req) {
        body += chunk;
        if (body.length > MAX_BODY_BYTES) return TOO_LARGE;
      }
      try {
        return JSON.parse(body);
      } catch {
        return undefined; // refused by the caller
      }
    };
    const readJson = async () => { // undefined after a 413 reply, so callers `return` on it
      const body = await readBody();
      if (body !== TOO_LARGE) return { body };
      reply(413, 'text/plain', 'request body too large');
      return undefined;
    };
    if (pathname === '/') {
      if (req.method !== 'GET') return reply(405, 'text/plain', 'method not allowed');
      return reply(200, 'text/html', inboxPage(approver.listPending(), Math.floor(Date.now() / 1000)));
    }
    if (pathname === '/enroll') {
      if (req.method === 'GET') {
        const issued = approver.enrollChallenge();
        return issued.status === 'ready' ? reply(200, 'text/html', enrollPage(issued.challenge, rpId)) : reply(409, 'text/html', refusalPage(issued.message));
      }
      if (req.method !== 'POST') return reply(405, 'text/plain', 'method not allowed');
      const parsed = await readJson();
      if (!parsed) return;
      const result = approver.enroll(parsed.body?.code, parsed.body);
      return reply(result.status === 'enrolled' ? 200 : 403, 'application/json', JSON.stringify(result));
    }
    const rj = /^\/reject\/([^/]+)\/([^/]+)$/.exec(pathname);
    if (rj) {
      const reject = { override: approver.rejectOverride }[rj[1]];
      if (!reject) return reply(404, 'text/plain', 'not found');
      if (req.method !== 'POST') return reply(405, 'text/plain', 'method not allowed');
      const result = reject(decodeURIComponent(rj[2]));
      return reply(result.status === 'rejected' ? 200 : 409, 'application/json', JSON.stringify(result));
    }
    const ov = /^\/override\/([^/]+)$/.exec(pathname);
    if (ov) {
      const nonce = decodeURIComponent(ov[1]);
      if (req.method === 'GET') {
        const prepared = approver.prepareOverride(nonce);
        return prepared.status === 'ready' ? reply(200, 'text/html', overridePage(prepared, rpId)) : reply(409, 'text/html', refusalPage(prepared.message));
      }
      if (req.method !== 'POST') return reply(405, 'text/plain', 'method not allowed');
      const parsed = await readJson();
      if (!parsed) return;
      const result = approver.approveOverride(nonce, parsed.body);
      return reply(result.status === 'approved' ? 200 : 403, 'application/json', JSON.stringify(result));
    }
    return reply(404, 'text/plain', 'not found');
  };
}

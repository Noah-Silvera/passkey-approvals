#!/usr/bin/env node
// Passkey approval service for guard overrides (the override-approval half of the rule-enforcement toolkit).
//
//   node server.mjs                       serve the approval pages on 127.0.0.1:$APPROVALS_PORT (default 4391)
//   node server.mjs regenerate-code       (as the service user) open enrolment again to add a passkey
//   node server.mjs approve-override <n>  approve a pending override without a browser (break-glass; run as the state owner)
//
// With no passkey enrolled, the service opens enrolment on start: the one-time code is written to
// <state>/passkey/enroll-code (mode 0600), valid 15 minutes. Serve the page behind HTTPS on the origin you set in
// APPROVALS_ORIGIN, with the relying-party id APPROVALS_RP_ID (a WebAuthn requirement; `localhost` works for a local trial).
import http from 'node:http';
import path from 'node:path';
import { createApprover, createHandler, DEFAULT_OVERRIDE_DIR } from './approver.mjs';

const rpId = process.env.APPROVALS_RP_ID ?? 'localhost';
const origin = process.env.APPROVALS_ORIGIN ?? 'http://localhost:4391';
const stateRoot = process.env.RULE_TOOLKIT_STATE_DIR;
const approver = createApprover({
  log: console.log,
  rpId,
  origin,
  stateDir: process.env.APPROVALS_STATE ?? (stateRoot ? path.join(stateRoot, 'passkey') : undefined),
  overrideDir: process.env.APPROVALS_OVERRIDE_DIR ?? (stateRoot ? path.join(stateRoot, 'override-nonces') : DEFAULT_OVERRIDE_DIR),
});
if (process.argv[2] === 'regenerate-code') {
  const r = approver.startEnrollment({ regenerate: true });
  console.log(r.status === 'ready' ? 'enrolment code written to the state dir enroll-code file' : r.message);
  process.exit(r.status === 'ready' ? 0 : 1);
}
if (process.argv[2] === 'approve-override') {
  if (!process.argv[3]) {
    console.error('usage: approve-override <6-hex-nonce>');
    process.exit(2);
  }
  const r = approver.approveOverrideAsRoot(process.argv[3]);
  console.log(r.message);
  process.exit(r.status === 'approved' ? 0 : 1);
}
const startup = approver.startEnrollment();
if (startup.status === 'ready') console.log('no passkey enrolled: enrolment open for 15 minutes, code in the state dir enroll-code file');
const server = http.createServer(createHandler(approver, rpId));
server.listen(Number(process.env.APPROVALS_PORT ?? 4391), '127.0.0.1');

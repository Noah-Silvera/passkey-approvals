#!/usr/bin/env -S /usr/bin/node
// Waits for the owner's passkey approval of a guard override by polling the guard daemon's read-only status route.
// Exit 0 = approved (re-run the identical command); 1 = unknown/used/expired/daemon unreachable; 2 = bad usage.
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const NONCE = /^[0-9a-f]{6}$/;
const GIVE_UP_MS = 660_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export async function waitForOverride({ nonce, base = process.env.GUARD_DAEMON_URL || 'http://127.0.0.1:4390', intervalMs = 3000, fetchImpl = fetch }) {
  const started = Date.now();
  for (;;) {
    let body = null;
    try {
      const r = await fetchImpl(`${base}/override/${nonce}`);
      if (r.status === 404) return 1;
      body = await r.json();
    } catch {
      if (Date.now() - started >= GIVE_UP_MS) return 1;
      await sleep(intervalMs);
      continue;
    }
    if (body?.status === 'approved') return 0;
    if (body?.status !== 'pending') return 1;
    if (Date.now() / 1000 >= (body.expires ?? 0)) return 1;
    await sleep(intervalMs);
  }
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const nonce = process.argv[2];
  if (!NONCE.test(String(nonce))) {
    console.error('usage: wait.mjs <6-hex-nonce>');
    process.exit(2);
  }
  const code = await waitForOverride({ nonce });
  console.log(code === 0 ? `override ${nonce} approved: re-run the identical command` : `override ${nonce} not approved (expired, used, unknown or daemon unreachable)`);
  process.exit(code);
}

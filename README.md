# passkey-approvals

Passkey (WebAuthn) approval service for guard overrides: the owner signs the exact blocked command; an agent can file a block but never approve one. Includes the wait client and a break-glass approve-override command.

The approval half of the one-door override rule: when a guard blocks something the owner may still want, it mints a nonce bound to the exact command. This service renders that command and asks the owner for a passkey assertion over `nonce, command digest, session, expiry`. Only an enrolled, user-verified ES256 credential whose sign counter advances can approve; the prepared record is single-use and lapses after 15 minutes; the digest is recomputed from the stored record at approve time, so a changed record voids the signature. Reject needs no passkey, because rejecting can only deny.

Run it (any init system; give it its own user, and keep the state directory unwritable by the sessions it serves):

```
APPROVALS_RP_ID=approve.example.org APPROVALS_ORIGIN=https://approve.example.org node server.mjs
node wait.mjs <nonce>             # an agent waits for the owner; exit 0 = approved, re-run the identical command
node server.mjs approve-override <nonce>   # break-glass for the state owner, no browser
node server.mjs regenerate-code   # open enrolment again to add another passkey
```

Put HTTPS in front of the loopback port (WebAuthn needs a secure origin; `localhost` works for a local trial). First start with no passkey opens enrolment: the one-time code is in `<state>/passkey/enroll-code` (0600), valid 15 minutes, so enrolling stays a by-hand action by whoever can read that file.

Config: `RULE_TOOLKIT_STATE_DIR` (shared with the `guard-daemon` plugin: nonces in `override-nonces/`, credentials under `passkey/`), `APPROVALS_PORT` (4391), `APPROVALS_RP_ID`, `APPROVALS_ORIGIN`, `APPROVALS_STATE`, `APPROVALS_OVERRIDE_DIR`; the wait client reads `GUARD_DAEMON_URL`. Pages send a strict CSP (per-response nonce, no external loads, no framing). Needs Node 20+.

## Install

```
/plugin marketplace add Noah-Silvera/passkey-approvals
/plugin install passkey-approvals@passkey-approvals
```

Part of the rule-enforcement toolkit for Claude Code (fail closed, block and never rewrite, ratchet baselines, report a bypass instead of using it). MIT licensed.

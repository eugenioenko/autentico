| Field | Value |
|---|---|
| Date | 2026-12-11 (America/Los_Angeles) |
| Auditor | OpenAI GPT-6 (Codex), run at the direction of eugenioenko |
| Commit audited | `1890138` (`18901386ddaff9dbcc9e1783126a9afabac38446`) |
| Scope | Incremental source review since [November 10](2026-11-10-gpt-6-astra-security-review.md) (`e728016`). Client access, signup invitations, credential hashing, JWT signing, back-channel logout and selected UI changes. Black-box HTTP checks on two isolated local installations. |

## Findings

| Severity | Description | Location | Evidence | Status |
|---|---|---|---|---|
| LOW | **1. Failed email retries leave an invitation rotation unrecorded.** The original link stops working, but the audit history gives no indication of who replaced it or whether delivery failed. | `pkg/signupinvite/handler.go:169-185` | Source and HTTP with a local SMTP stub | Open |
| LOW | **2. Client access policy edits look like ordinary metadata edits.** The update event identifies the actor and client but omits which security settings changed. | `pkg/client/handler.go:159-176`, `pkg/client/update.go:132-186` | Source and admin audit API | Open |
| LOW | **3. Pending back-channel logout work has no explicit bound.** The delivery limit covers active requests. Waiting batches retain their targets and can delay remote logout and shutdown. | `pkg/backchannel/service.go:67-91`, `pkg/backchannel/model.go:12-14`, `pkg/cli/start.go:405-407` | Source only | Open |

### 1. Invitation rotation and delivery

The retry handler replaces the stored digest before sending mail. A delivery
error returns 502 before the handler records `signup_invite_resent`. Keeping
the old secret invalid is consistent with the [invitation policy](../rfc/signup-invites.md).
The audit log should also record this administrative action even when delivery fails.

Both profiles produced the same sequence for one personal invitation.

| Action | HTTP result | Events for this invitation |
|---|---|---|
| Local mail stub accepts creation | 201, original link opens with 303 | Created |
| Stub returns SMTP 451 on retry | 502, original link now returns 410 | Created |
| Stub accepts the next retry | 204 | Created, resent |

Record rotation immediately after the database write succeeds. Record delivery
outcome separately with a fixed failure category. Keep the invitation ID and
actor, and omit the address, link, secret and raw SMTP response. A regression
should check the old link and audit history for both delivery outcomes.

### 2. Client policy changes

Removing the only allowed user produced a `client_updated` event with empty
detail. The next refresh was correctly refused. An operator investigating the
denial can see that someone edited the client, but cannot tell whether they
changed access rules or just renamed it.

Record which policy fields changed and whether restriction was enabled or
disabled. Derive the summary from committed changes. Omit membership lists,
names, secrets and callback URLs. Check that a cosmetic edit stays distinguishable
from a policy edit and that a rejected update emits no success event.
These first two recommendations follow the [OWASP logging guidance on administrative actions](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#which-events-to-log).

### 3. Logout delivery backlog

Each nonempty notification batch starts a goroutine before acquiring one of
eight delivery slots. The five-second HTTP timeout starts with delivery and
does not cover time waiting for a slot. Shutdown waits for all batches.
Local session revocation commits first, so delayed delivery affects when
relying parties learn about logout. No resource exhaustion or shutdown failure
was observed or simulated.

Bound the pending work and define a shutdown deadline. Preserve post-commit
delivery, record queue overflow or expiry without token data, and keep local
revocation independent of network availability. Verify those guarantees with
a controlled slow receiver when implementing the change.

## What passed

### Black-box observations

The [sanitized observations](evidence/2026-12-11/observations.txt) cover 54 HTTP
responses, 27 each for RS256 with bcrypt and ML-DSA-65 with Argon2id.

| Control | Observed in both profiles |
|---|---|
| Discovery and signing | Discovery advertised the configured issuer and a single ID-token signing algorithm. JWKS returned one public key. Access and ID token headers matched its algorithm and key ID. |
| API boundaries | Anonymous requests to the invitation list and account app list returned 401. The temporary administrator could create and list invitations. The same admin bearer returned 401 after session revocation. |
| Invitation handling | Opening a personal link returned 303 to a URL containing only the public invitation ID. The response set a Secure, HttpOnly, SameSite=Lax host cookie and `Referrer-Policy: no-referrer`. The list showed zero uses and omitted the secret. Revocation returned 204 and reopening returned 410 without a cookie. Email creation returned only an ID. |
| Restricted client | The allowed user received tokens. Clearing the final user kept restriction enabled with both lists empty. Refresh returned 400 `invalid_grant`. The denial event details contained only `user_id` and `flow`. |
| Back-channel logout | Revoking all sessions produced one callback to the registered local confidential client. The `logout+jwt` had the expected audience, event and ID-token session ID, a 120-second lifetime and no nonce. |
| Response headers | The recorded IdP responses contained `no-store`, `DENY`, `nosniff` and a CSP script nonce. |

### Source review

- **Client access.** The explicit restriction flag survives empty lists.
  Browser completion checks access before session creation. Consent checks both
  GET and POST. Device approval, user grants and ForwardAuth also consult the
  policy. See [client access §§2–6](../rfc/client-access.md),
  `pkg/mfa/finish.go:106-117`, `pkg/consent/handler.go:69,108`,
  `pkg/account/device.go:111`, `pkg/token/handler.go:345-364` and
  `pkg/forwardauth/session.go:52`.
- **Invitation redemption.** The account client and browser secret are checked
  together. The conditional use update rechecks availability and email binding
  in the account transaction. Invited passkey registration includes the
  challenge claim and credential insert in that transaction. See
  `pkg/signupinvite/store.go:54-100` and `pkg/passkey/handler.go:571-594`.
- **Credential handling.** The [Argon2id profile](../rfc/credential-hashing.md)
  has fixed costs, a four-operation limit, strict salt and tag decoding and a
  constant-time comparison. Password verification rechecks the stored hash and
  lockout state inside the writer. See `pkg/credentialhash/hash.go:15-91` and
  `pkg/user/authenticate.go:21-64`.
- **Keys and logout.** The access-token parser pins the configured algorithm.
  Recognized keys of the wrong algorithm fail initialization before database
  open. Browser session IDs are derived per client. The IdP cascade queues
  delivery after commit and the HTTP client refuses redirects. See
  `pkg/jwtutil/validate.go:66-83`, `pkg/key/key.go:69-79`,
  `pkg/cli/start.go:97-114`, `pkg/backchannel/sid.go:15-20`,
  `pkg/idpsession/cascade.go:119-123` and `pkg/backchannel/service.go:25-33`.
- **Account UI.** Password visibility defaults to masked and stays local to
  each field. Closing the TOTP removal form clears the password, code and
  error. See `account-ui/src/components/PasswordInput.tsx:7-22` and
  `account-ui/src/components/TotpCard.tsx:17-41`.

## False positives considered

- **An empty allowlist reopens a restricted client.** The flag is independent
  of the lists. The observed removal and denied refresh disprove this for the
  exercised flow. The helper at `pkg/client/access.go:27-30` treats a nil client
  as unrestricted, but reviewed callers resolve the client first or stop on
  lookup failure (see `pkg/client/read.go:100-114` and
  `pkg/client/access.go:51-60`). A defensive nil rejection would make the helper match the
  [fail-closed contract](../rfc/client-access.md#3-enforcement) on its own.
- **The invitation secret appears in the redirect.** The original link carries
  the secret. The observed redirect contained only the ID, and resolution also
  requires the browser cookie. See `pkg/signupinvite/handler.go:79-90` and
  `pkg/signupinvite/store.go:55-70`.

## Method and limits

Source references use the audited commit. The HTTP build used a temporary
archive of that commit, Go 1.25.1 on linux/amd64 and `CGO_ENABLED=0`.
The temporary build bound only to `127.0.0.1` at `pkg/cli/start.go:391` and
used empty embedded UI index files. Each profile used fresh keys, a new
database, CLI onboarding with the admin password grant enabled, a local SMTP
stub and a local HTTP logout receiver. No external messages were delivered.
The observed responses came from the public and authenticated HTTP interfaces.

No project test suites, dependency scans, offensive penetration tests, load
tests, real browsers, TLS proxies or external providers were used. JWT fields
were inspected without independent signature verification. The observations
do not establish security of a production installation or resolve earlier
findings. This report changes no application code. Future fixes should link
their PR and regression under `tests/security/` in the relevant status cell.

See [security invariants](../rfc/security-invariants.md), [protocol compliance](../rfc/rfc.md),
[OIDC conformance](../openid.md) and [CVE regression mapping](../tests/security/CVE_REFERENCE.md).

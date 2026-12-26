# RFC Compliance Review Plan

## Overview

Ten phases tackling one spec at a time, in dependency order. Each phase: read spec sections, review code paths, fix bugs, add unit + e2e tests (both positive and negative), annotate response/validation code with RFC comments, fill in the MUST/SHOULD/MAY table, review Security Considerations, and verify discovery document reflects the phase's features.

| Phase | Spec | Est. Time | Status |
|---|---|---|---|
| 1 | RFC 6749 — OAuth 2.0 Core | 2–3h | ✅ Done (2026-03-30) |
| 2 | RFC 6750 — Bearer Token Usage | 1.5h | ✅ Done (2026-03-30) |
| 3 | RFC 7636 — PKCE | 1.5h | ✅ Done (2026-03-30) |
| 4 | RFC 7009 — Token Revocation | 1.5h | ✅ Done (2026-03-30) |
| 5 | RFC 7662 — Token Introspection | 1.5h | ✅ Done (2026-03-30) |
| 6 | OIDC Core 1.0 | 3h | ✅ Done (2026-03-30) |
| 7 | OIDC Discovery 1.0 | 1h | ✅ Done (2026-03-30) |
| 8 | OIDC RP-Initiated Logout 1.0 | 1.5h | ✅ Done (2026-04-03) |
| 9 | RFC 7591 — Dynamic Client Registration | 1.5h | ✅ Done (2026-04-03) |
| 10 | RFC 8414 — OAuth 2.0 Authorization Server Metadata | 0.5h | ✅ Done (2026-04-03) |
| 11 | RFC 6749 §4.4 — Client Credentials Grant | 1h | ✅ Done (2026-04-06) |
| 12 | RFC 6819/9700 — Refresh Token Rotation | 1h | ✅ Done (2026-04-07) |
| 13 | RFC 8628 — Device Authorization Grant | 2h | ✅ Done (2026-05-09) |
| 14 | OIDC Back-Channel Logout 1.0 | 3h | ✅ Done (2026-12-10) |

**Recommended order:** 1 → 4 → 5 → 2 → 3 → 6 → 7 → 8 → 9 → 10

---

## Cross-Cutting Rules (apply to every phase)

### 0. Read the spec first
Before touching any code, read every section listed in the phase's "What to check" table in the actual RFC file (`rfc/` directory). Do not rely on the table alone — it was written before the code was fully reviewed and may be incomplete. If a section references other sections, read those too. The goal is to find requirements the table does not yet list, not just to confirm the ones it does. Add missing rows to the table before starting any code work.

### 1. Inline RFC Comments — responses
For every code path that returns an API value or error (success responses, error responses, redirects with error params), add an inline comment referencing the exact spec section that mandates the behavior:

```go
// RFC 7009 §2.2: server MUST return 200 for all revocation requests, including invalid tokens
// RFC 6749 §5.2: invalid_client MUST use 401, all other errors use 400
// OIDC Core §3.1.3.3: nonce MUST be included in ID token if present in auth request
```

Never remove or replace an existing RFC annotation. If the section reference needs correcting, keep the original and add the corrected one alongside it.

### 2. Inline RFC Comments — request validation
Same rule for input validation: wherever a parameter is validated or rejected, annotate with the spec clause that requires the check:

```go
// RFC 7636 §4.1: code_verifier MUST be 43–128 characters, unreserved charset only
// RFC 6749 §4.1.3: redirect_uri MUST match the value used in the authorization request
```

### 3. MUST / SHOULD / MAY compliance table
Each phase section includes a small table tracking keyword-level compliance:

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §2.2 | Return 200 for all revocation requests | ✅ |
| SHOULD | §2.2 | Revoke associated access token on refresh revocation | ✅ |
| MAY | §2.1 | Accept `token_type_hint` | ✅ |

This makes the compliance posture explicit and helps prioritise what is a hard requirement vs best-effort.

Before marking any item ✅, read the relevant code and confirm the implementation actually exists. "pending" means not yet implemented — do not change status without verifying the code first.

### 4. Tests — positive and negative
For every bug fixed or behavior enforced, add both a positive test (the happy path works) and a negative test (the violation is rejected). This applies to unit tests and e2e tests. A fix with only one polarity is incomplete: a positive-only test doesn't prove the guard works; a negative-only test doesn't prove the feature works.

List both polarities explicitly in the phase's Tests section, even when the positive counterpart is a pre-existing test. Nothing should be left implicit.

### 5. Security Considerations checklist
Each RFC has a Security Considerations section. At the end of each phase, review it and add a checklist item for anything actionable. Mark items as implemented, skipped (with reason), or a new bug.

### 6. Discovery cross-check
At the end of each phase, verify that every endpoint or capability introduced by that spec is correctly advertised in `/.well-known/openid-configuration`. Do not defer discovery gaps to Phase 7 — fix them in the phase that owns the feature.

---

## Bug Inventory

| Severity | Location | Issue | Spec Reference | Status |
|---|---|---|---|---|
| High | `pkg/token/revoke.go:55` | Returns `401` for expired/invalid tokens instead of `200` | RFC 7009 §2.2 | ✅ Fixed (PR #108) |
| High | `pkg/introspect/handler.go:52` | Returns `401 invalid_token` for inactive tokens instead of `200 {"active":false}` | RFC 7662 §2.2 | ✅ Fixed (PR #108) |
| High | `pkg/introspect/handler.go:31` | Accepts only `application/json`; spec requires `application/x-www-form-urlencoded` | RFC 7662 §2.1 | ✅ Fixed (PR #108) |
| Medium | `pkg/authorize/handler.go:229` | `error_description` not URL-encoded in redirect URL | RFC 6749 §4.1.2.1 | ✅ Fixed (PR #108) |
| Medium | `pkg/token/handler.go` + `pkg/token/revoke.go` | No client authentication on revoke and introspect endpoints | RFC 7009 §2.1, RFC 7662 §2.1 | ✅ Both fixed (appsec-2026-04-07) |
| Medium | `pkg/wellknown/handler.go` | Missing `introspection_endpoint`, `revocation_endpoint`, `code_challenge_methods_supported` | RFC 7662 §4, RFC 7009 §4, RFC 7636 §6.2 | ✅ Fixed (PR #108) |
| Medium | `pkg/token/generate.go:26-44` | Access token always embeds profile/email claims regardless of scope | OIDC Core §5.4 | ✅ Fixed (PR #108) |
| Medium | all protected endpoints | Missing `WWW-Authenticate` header on 401 responses | RFC 6750 §3 | ✅ Fixed (PR #108) |
| Low | `pkg/token/authorization_code.go:84` | `code_verifier` length/charset not validated (43–128 chars, unreserved only) | RFC 7636 §4.1 | ✅ Fixed (PR #108) |
| Low | `pkg/wellknown/handler.go:33` | Advertises `token`, `id_token` response types that are not implemented | OIDC Discovery §3 | ✅ Fixed (PR #108) |
| Low | `pkg/token/generate.go:37` | `acr: "password"` in access token is non-standard | OIDC Core §2 | ✅ Fixed (PR #108) |
| Low | `pkg/token/handler.go` | `scope` absent from token response for `refresh_token` grant | RFC 6749 §5.1 | ✅ Fixed (PR #108) |

---

## Phase 1 — RFC 6749: OAuth 2.0 Core

**File:** `rfc/rfc6749.txt`

| Section | What to check | Code path |
|---|---|---|
| §3.1 | `response_type` validation, required params | `pkg/authorize/handler.go`, `pkg/authorize/model.go` |
| §4.1.2 | Auth response: `code`, `state`; `state` MUST echo client's value | `pkg/login/handler.go` redirect construction |
| §4.1.2.1 | `error_description` MUST be URL-encoded in redirect | `pkg/authorize/handler.go` `redirectWithError` |
| §4.1.3 | Token request: `grant_type`, `code`, `redirect_uri`, client auth | `pkg/token/handler.go`, `pkg/token/authorization_code.go` |
| §4.1.4 | Token response: `scope` must be omitted if identical to requested | `pkg/token/model.go` `TokenResponse` |
| §4.3 | ROPC: `invalid_grant` vs `invalid_client` error codes and account eligibility; lockout uses generic invalid credentials | `pkg/token/handler.go` password block; required email verification precedes MFA/issuance, preserving the browser admin exemption (#542) |
| §4.6 | Refresh: `scope` MUST NOT exceed original; `scope` MUST appear in response | `pkg/token/refresh_token.go` |
| §5.2 | Error response: `error`, `error_description`, HTTP 400 (401 only for `invalid_client`) | `pkg/utils/responses.go` |
| §10.6 | Auth code replay: revoke authorization-code tokens for the affected user and client | `pkg/token/revoke.go` |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §4.1.2 | Echo `state` unchanged in auth response | ✅ Fixed (2026-03-30) |
| MUST | §4.1.2.1 | URL-encode `error_description` in redirect | ✅ Fixed (PR #108) |
| MUST | §4.1.3 / §10.6 | Validate registered client and redirect URI; reject codes without a client binding | ✅ Federation validates at begin, callback and issuance; code exchange rejects empty client bindings (#462). Signed magic-link, signup, verification and passkey requests independently validate registration, scopes and PKCE (#463). |
| MUST | §5.2 | Use HTTP 400 for all errors except `invalid_client` (401) | ✅ Verified + annotated (2026-03-30) |
| MUST | §5.2 | Distinguish unsupported grants, missing grants and client grant restrictions | ✅ Unknown nonempty grants return unsupported_grant_type before client policy; missing/empty grants remain invalid_request (#515). |
| MUST NOT | §4.6 | Refresh grant MUST NOT issue scope broader than original | ✅ Fixed (2026-03-30) |
| SHOULD | §4.1.4 | Omit `scope` from token response if identical to requested | ⏭ Skipped — always including scope is safe and aids client transparency |
| SHOULD | §10.6 | Revoke affected client's authorization-code tokens on auth code replay detection | ✅ Verified + annotated (2026-03-30) |

**Security Considerations (§10):**
- [x] §10.3: Auth codes MUST be single-use and short-lived — `auth_codes.used` flag enforced, expiry validated in `authorization_code.go`
- [x] §10.6: Auth code interception — PKCE mitigates; `RevokeTokensByUserAndClient` called on replay; PKCE is now enforced for all public clients (RFC 9700 §2.1.1)
- [x] §10.12: CSRF on redirect — `state` is now URL-encoded and echoed unchanged via `url.Values` in both `login/handler.go` and `authorize/handler.go` SSO path

**Discovery cross-check:** RFC 6749 does not define a discovery document — no action needed.

**Tests:**
- Unit: `error_description` URL-encoding — covered by `redirectWithError` using `url.Values` (no separate test needed; existing redirect tests exercise this path)
- Unit: `scope` present in token response for `refresh_token` grant — `TestHandleToken_RefreshTokenGrant_ScopeInResponse` (pre-existing)
- Unit: `TestHandleToken_RefreshTokenGrant_ScopeExpansion_Rejected` ✅ Added
- Unit: `TestHandleToken_RefreshTokenGrant_ScopeDownscope` ✅ Added
- Unit: `TestIsScopeSubset` ✅ Added
- E2e: `TestAuthorizationCodeFlow_StateWithSpecialChars` ✅ Added — verifies state with `=`, `&`, `+` is preserved exactly (exercises URL-encoding fix)
- E2e: `TestAuthorizationCodeFlow_ScopeExpansionOnRefresh_Rejected` ✅ Added — negative test
- E2e: `TestAuthorizationCodeFlow_ScopeDownscope` ✅ Added — positive test

---

## Phase 2 — RFC 6750: Bearer Token Usage

**File:** `rfc/rfc6750.txt`

| Section | What to check | Code path |
|---|---|---|
| §2.1 | `Bearer ` prefix parsing (capital B, single space) | `pkg/utils/extract_bearer_token.go` |
| §2.2 | Form-encoded `access_token`: only `application/x-www-form-urlencoded`, POST only, not alongside header | `pkg/userinfo/handler.go` |
| §3.1 | `WWW-Authenticate` header MUST be set on 401 responses | all protected endpoints |
| §3.1 | `WWW-Authenticate: Bearer realm="...", error="...", error_description="..."` format | all protected endpoints |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §3.1 | Set `WWW-Authenticate` header on 401 | ✅ Fixed (PR #108); extended to `admin_auth` and `auth_audience` middleware (2026-03-30) |
| MUST NOT | §2.2 | Reject requests with token in both header and body | ✅ Fixed (2026-03-30) |
| SHOULD | §3.1 | Reject insufficient privileges with 403 | Admin API checks the audience and live role. Only six directory reads also accept `directory` (#659). |
| SHOULD | §2.1 | Accept `Bearer` prefix case-insensitively | ✅ Fixed (2026-03-30) |
| SHOULD | §2.2 | Support form-encoded `access_token` on POST endpoints | ✅ Verified — already implemented in `userinfo/handler.go` |

**Security Considerations (§5):**
- [x] §5.3: No endpoint accepts `access_token` as a URI query parameter — verified; `TestUserInfo_QueryParamToken_NotAccepted` confirms 401 for query-param attempts
- [x] §5.1: TLS enforced at infrastructure level; secure cookie flags gated on `AUTENTICO_CSRF_SECURE_COOKIE` / `AUTENTICO_REFRESH_TOKEN_SECURE`

**Discovery cross-check:** RFC 6750 does not add discovery fields — no action needed.

**Tests:**
- Unit: `TestExtractBearerToken_CaseInsensitive` ✅ Added — positive (lowercase, uppercase, mixed) and negative (wrong scheme)
- Unit: `TestHandleUserInfo_DualCredentials_Rejected` ✅ Added — negative
- Unit: `TestHandleUserInfo_CaseInsensitiveBearer` ✅ Added — positive
- Unit: `TestAdminAuthMiddleware_WWWAuthenticate_On401` ✅ Added — negative (missing, invalid format, invalid token)
- Unit: `TestAdminAuthMiddleware_CaseInsensitiveBearer` ✅ Added — positive
- Unit: `TestAuthAudienceMiddleware_WWWAuthenticate_On401` ✅ Added — negative
- Unit: `TestAuthAudienceMiddleware_CaseInsensitiveBearer` ✅ Added — positive
- E2e: `TestUserInfo_WWWAuthenticateHeader` ✅ Added — negative (no token, invalid token)
- E2e: `TestUserInfo_FormBodyToken` ✅ Added — positive
- E2e: `TestUserInfo_DualCredentials_Rejected` ✅ Added — negative
- E2e: `TestUserInfo_QueryParamToken_NotAccepted` ✅ Added — negative (§5.3 guard)

---

## Phase 3 — RFC 7636: PKCE

RFC 9700 §4.8.2: reject a verifier without an original challenge before consuming the code. Confidential non-PKCE exchanges without a verifier remain supported (#546).

**File:** `rfc/rfc7636.txt`

| Section | What to check | Code path |
|---|---|---|
| §4.1 | `code_verifier`: 43–128 chars, unreserved chars only | `pkg/token/authorization_code.go` `validateCodeVerifier` |
| §4.2 | `code_challenge`: `BASE64URL(SHA256(ASCII(verifier)))`, no padding | `pkg/token/authorization_code.go` `verifyCodeChallenge` |
| §4.3 | `code_challenge_method` absent → default to plain | `pkg/authorize/handler.go`, `pkg/client/authorize.go`, `pkg/token/authorization_code.go` |
| §4.3 | If challenge was sent, verifier MUST be sent on exchange | `pkg/token/authorization_code.go` line 56 |
| §4.4.1 | Unsupported method → `invalid_request` error | `pkg/authorize/handler.go` (only S256 advertised) |
| §4.6 | Server verifies code_verifier before returning tokens | `pkg/token/authorization_code.go` line 70 |
| §6.2 | `code_challenge_methods_supported` in discovery | `pkg/wellknown/handler.go` |
| §7.2 | `plain` SHOULD NOT be used | `pkg/authorize/handler.go` — rejected when `AuthPKCEEnforceSHA256` is true (default) |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §4.1 | Validate verifier length (43–128) and charset | ✅ Fixed (PR #108) |
| MUST | §4.3 | Require verifier on exchange if challenge was present | ✅ Verified + annotated (2026-03-30) |
| MUST | §4.6 | Verify code_verifier against code_challenge; return `invalid_grant` on mismatch | ✅ Verified + annotated (2026-03-30) |
| MUST | §4.4.1 | Unsupported transformation → `invalid_request` | ✅ Shared PKCE validation rejects unsupported/unbound methods at authorize before login or SSO, including confidential clients (#517). |
| MUST | §4.3 | Default an omitted `code_challenge_method` to `plain` | ✅ Normalize before signing/code issuance; shared validation applies S256 enforcement, all new codes persist the default explicitly; historical unlabelled S256 bindings remain unchanged (#518). |
| SHOULD NOT | §7.2 | `plain` method SHOULD NOT be used | ✅ Rejected by default (`AuthPKCEEnforceSHA256=true`); configurable for backwards-compat |
| MUST | — | Enforce PKCE for public clients (RFC 9700 §2.1.1 / OAuth 2.1) | ✅ Fixed — authorize endpoint rejects public clients without `code_challenge` |
| MAY | §5 | Accept confidential clients without PKCE (backwards compatibility) | ✅ Confidential clients can omit PKCE |

**Security Considerations (§7):**
- [x] §7.1: Entropy of `code_verifier` — client-side concern; `validateCodeVerifier` enforces 43–128 chars (≥256 bits of entropy when base64url-encoded from 32 octets)
- [x] §7.2: `plain` rejected by default when `AuthPKCEEnforceSHA256` is true (the default); discovery advertises only `S256` while enforced, adding `plain` when enabled for legacy compatibility
- [x] §7.3: Salting not needed — code_verifier contains sufficient entropy per spec
- [x] §7.5: TLS enforced at infrastructure level; secure cookie flags gated on bootstrap config

**Discovery cross-check:**
- [x] `code_challenge_methods_supported: ["S256"]` present in `/.well-known/openid-configuration` — verified by `TestHandleWellKnownConfig_RFC8414_Endpoints`

**Tests:**
- Unit: `TestValidateCodeVerifier_TooShort` — verifier shorter than 43 chars → rejected ✅ Pre-existing
- Unit: `TestValidateCodeVerifier_TooLong` — verifier longer than 128 chars → rejected ✅ Pre-existing
- Unit: `TestValidateCodeVerifier_MinLength` — boundary at 43 chars → accepted ✅ Pre-existing
- Unit: `TestValidateCodeVerifier_MaxLength` — boundary at 128 chars → accepted ✅ Pre-existing
- Unit: `TestValidateCodeVerifier_InvalidChars` — `+`, `/`, space → rejected ✅ Pre-existing
- Unit: `TestValidateCodeVerifier_AllUnreservedChars` — full unreserved charset → accepted ✅ Pre-existing
- Unit: `TestVerifyCodeChallenge_S256` — S256 valid + invalid (RFC 7636 Appendix B vector) ✅ Pre-existing, annotated
- Unit: `TestVerifyCodeChallenge_Plain` — plain valid + invalid ✅ Pre-existing, annotated
- Unit: `TestCreateAuthCode_PKCEMethodBinding` and default-method flow tests — new omissions persist plain; `TestVerifyCodeChallenge_LegacyUnlabelledS256` preserves old S256 bindings ✅ Fixed (#518)
- Unit: `TestVerifyCodeChallenge_UnsupportedMethod` — unknown method rejected ✅ Pre-existing, annotated
- Unit: `TestHandleWellKnownConfig_RFC8414_Endpoints` — asserts `code_challenge_methods_supported` includes `S256` ✅ Pre-existing
- Unit: `TestHandleAuthorize_PKCE_PlainRejected` — plain rejected at authorize endpoint (default config) ✅ Pre-existing
- Unit: `TestHandleAuthorize_PKCE_PlainAllowed_WhenFlagDisabled` — plain allowed when enforcement off ✅ Pre-existing
- Unit: `TestHandleAuthorize_PKCE_S256Accepted` — S256 accepted at authorize endpoint ✅ Pre-existing
- E2e: `TestAuthorizationCodeFlow_PKCE_S256` — full S256 flow end-to-end ✅ Pre-existing
- E2e: `TestAuthorizationCodeFlow_PKCE_WrongVerifier` — wrong verifier → `invalid_grant` ✅ Pre-existing
- E2e: `TestAuthorizationCodeFlow_PKCE_MissingVerifier` — missing verifier when challenge present → error ✅ Pre-existing
- E2e: `TestAuthorizationCodeFlow_PKCE_Plain` — full plain flow end-to-end (enforcement off) ✅ Added
- E2e: `TestAuthorizationCodeFlow_PKCE_PlainRejected` — plain rejected when enforcement on (default) ✅ Added
- Unit: `TestHandleAuthorize_PKCE_RequiredForPublicClient` — public client without code_challenge → rejected ✅ Added
- Unit: `TestHandleAuthorize_PKCE_NotRequiredForConfidentialClient` — confidential client without code_challenge → allowed ✅ Added

---

## Phase 4 — RFC 7009: Token Revocation

**File:** `rfc/rfc7009.txt`

| Section | What to check | Code path |
|---|---|---|
| §2 | MUST support revocation of refresh tokens; SHOULD support access tokens | `pkg/token/revoke.go` — both supported (same row) |
| §2.1 | `token` REQUIRED, `token_type_hint` OPTIONAL | `pkg/token/revoke.go` lines 47-49 |
| §2.1 | Request MUST be HTTP POST with form-encoded body | `pkg/token/revoke.go` lines 35-43 |
| §2.1 | Client auth required for confidential clients | `pkg/token/revoke.go` — ✅ Fixed (appsec-2026-04-07): `client.AuthenticateClientFromRequest` enforced |
| §2.2 | MUST return `200` for all requests incl. invalid/expired/unknown tokens | `pkg/token/revoke.go` — ✅ Fixed (PR #108) |
| §2.2 | Refresh token revocation SHOULD also revoke associated access token | `pkg/token/revoke.go` — same row, both invalidated |
| §2.2 | Invalid `token_type_hint` MUST be ignored | `pkg/token/revoke.go` — hint not parsed, ignored |
| §4 | `revocation_endpoint` in discovery | `pkg/wellknown/handler.go` — ✅ present |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §2 | Support revocation of refresh tokens | ✅ Verified + annotated (2026-03-30) |
| MUST | §2.2 | Return 200 for all revocation requests, including invalid/unknown tokens | ✅ Fixed (PR #108) |
| MUST | §2.1 | `token` parameter required | ✅ Verified + annotated (2026-03-30) |
| MUST | §2.1 | Request is HTTP POST with `application/x-www-form-urlencoded` | ✅ Verified + annotated (2026-03-30) |
| MUST | §2.1 | Client authentication required | ✅ Fixed (appsec-2026-04-07) |
| SHOULD | §2 | Support revocation of access tokens | ✅ Verified (2026-03-30) — both token types supported |
| SHOULD | §2.2 | Revoking a refresh token SHOULD also revoke associated access token | ✅ Verified + annotated (2026-03-30) — same DB row |
| MAY | §2.1 | Accept `token_type_hint` | ✅ Silently accepted; server ignores it per spec allowance |

**Security Considerations (§5):**
- [x] §5: DoS countermeasures — rate limiting middleware applies to the revocation endpoint
- [x] §5: Already-revoked token returns 200 — no information leakage; `UPDATE` is a no-op on already-revoked rows
- [x] §5: TLS enforced at infrastructure level in production

**Discovery cross-check:**
- [x] `revocation_endpoint` present in `/.well-known/openid-configuration` — verified by `TestHandleWellKnownConfig_RFC8414_Endpoints`

**Tests:**
- Unit: `TestHandleRevoke_NonPostMethod` — GET rejected ✅ Pre-existing, annotated
- Unit: `TestHandleRevoke_MissingToken` — missing token → 400 ✅ Pre-existing, annotated
- Unit: `TestHandleRevoke_InvalidToken` — invalid token → 200 ✅ Pre-existing
- Unit: `TestHandleRevoke_ValidToken` — valid token revoked → 200 ✅ Pre-existing
- Unit: `TestHandleRevoke_InvalidToken_Returns200` — RFC 7009 §2.2 invalid token → 200 ✅ Pre-existing
- Unit: `TestHandleRevoke_UnknownToken_Returns200` — RFC 7009 §2.2 unknown token → 200 ✅ Pre-existing
- Unit: `TestHandleRevoke` — full revoke + verify DB ✅ Pre-existing
- Unit: `TestHandleRevoke_TokenTypeHint_Accepted` — `token_type_hint` accepted without error ✅ Added
- Unit: `TestHandleRevoke_InvalidTokenTypeHint_Ignored` — invalid hint ignored, still 200 ✅ Added
- Unit: `TestHandleRevoke_RefreshToken_AlsoRevokesAccess` — revoke by refresh → access also revoked ✅ Added
- E2e: `TestRevokedToken_UserInfoRejects` — revoked token rejected by userinfo ✅ Pre-existing
- E2e: `TestRevokedToken_IntrospectRejects` — revoked token → `{"active":false}` ✅ Pre-existing
- E2e: `TestRevokedToken_RefreshRejects` — revoked token's refresh rejected ✅ Pre-existing

---

## Phase 5 — RFC 7662: Token Introspection

**File:** `rfc/rfc7662.txt`

| Section | What to check | Code path |
|---|---|---|
| §2.1 | Request MUST be `application/x-www-form-urlencoded` | `pkg/introspect/handler.go` — ✅ Fixed (PR #108) |
| §2.1 | `token` REQUIRED | `pkg/introspect/handler.go` line 60 |
| §2.1 | Client authentication MUST be required | `pkg/introspect/handler.go` — ✅ Fixed (appsec-2026-04-07): `client.AuthenticateClientFromRequest` enforced |
| §2.2 | `active` REQUIRED in all responses | `pkg/introspect/handler.go` — ✅ always present |
| §2.2 | Active token: OPTIONAL fields (`scope`, `exp`, `iat`, `sub`, `iss`, `aud`, `jti`, `token_type`) | `pkg/introspect/handler.go`; `aud`/`jti` describe the presented JWT, absent claims omitted (#522) |
| §2.2 | Inactive token: MUST return `200 {"active":false}` only | `pkg/introspect/handler.go` `inactive()` — ✅ Fixed (PR #108) |
| §2.2 | SHOULD NOT include extra claims for inactive tokens | `pkg/introspect/handler.go` `inactive()` — only `{"active":false}` |
| §4 | Security checks: expiry, revocation, session liveness | `pkg/introspect/service.go` + handler session check |
| §4 | `introspection_endpoint` in discovery | `pkg/wellknown/handler.go` — ✅ present |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §2.1 | Accept `application/x-www-form-urlencoded` | ✅ Fixed (PR #108) |
| MUST | §2.1 | `token` parameter required | ✅ Verified + annotated (2026-03-30) |
| MUST | §2.1 | Require client authentication to prevent token scanning | ✅ Fixed (appsec-2026-04-07) |
| MUST | §2.2 | Return `200 {"active":false}` for invalid/expired/revoked tokens | ✅ Fixed (PR #108) |
| MUST | §2.2 | Include `active` field in all responses | ✅ Verified + annotated (2026-03-30) |
| MUST | §4 | Perform expiry, revocation, and validity checks | ✅ Verified + annotated (2026-03-30) |
| MAY | §2.2 | Include OPTIONAL metadata describing the presented token | ✅ `aud` is the submitted JWT audience array and `jti` its JWT identifier; omitted when absent (#522) |
| SHOULD NOT | §2.2 | Not return extra claims for inactive tokens | ✅ Verified (2026-03-30) — `inactive()` returns only `{"active":false}` |

**Security Considerations (§4):**
- [x] §4: Expiry check — `IntrospectToken` checks `time.Now().After(AccessTokenExpiresAt)`
- [x] §4: Revocation check — `IntrospectToken` checks `RevokedAt != nil`
- [x] §4: Session liveness — handler checks `session.SessionByAccessToken` and `DeactivatedAt`
- [x] §4: Rate-limit — rate limiting middleware applies to the introspection endpoint
- [x] §4: Client authentication enforced via `client.AuthenticateClientFromRequest` (Basic auth or `client_secret_post`) — fixed appsec-2026-04-07

**Discovery cross-check:**
- [x] `introspection_endpoint` present in `/.well-known/openid-configuration` — verified by `TestHandleWellKnownConfig_RFC8414_Endpoints`

**Tests:**
- Unit: `TestHandleIntrospect_FormEncoded_InvalidToken_ActiveFalse` — form-encoded, unknown → `{"active":false}` ✅ Pre-existing
- Unit: `TestHandleIntrospect_FormEncoded_ValidToken_Active` — form-encoded, valid → active ✅ Pre-existing
- Unit: `TestHandleIntrospectEmptyBody` — nil body → 400 ✅ Pre-existing
- Unit: `TestHandleIntrospectInvalidJSON` — malformed JSON → 400 ✅ Pre-existing
- Unit: `TestHandleIntrospectMissingToken` — missing token → 400 ✅ Pre-existing
- Unit: `TestHandleIntrospectInvalidToken` — invalid token → 200 `{"active":false}` ✅ Pre-existing
- Unit: `TestHandleIntrospectValidToken` — valid token → active ✅ Pre-existing
- Unit: `TestHandleIntrospectTokenNotInDB` — valid JWT not in DB → `{"active":false}` ✅ Pre-existing
- Unit: `TestHandleIntrospectTokenNoSession` — no session → `{"active":false}` ✅ Pre-existing
- Unit: `TestIntrospectTokenRevoked` — revoked → error (inactive) ✅ Pre-existing
- Unit: `TestHandleIntrospect_DbError` — DB error → `{"active":false}` ✅ Pre-existing
- Unit: `TestHandleIntrospect_ActiveToken_AllFields` — all OPTIONAL fields populated ✅ Added
- Unit: `TestHandleIntrospect_InactiveToken_NoExtraFields` — no extra claims for inactive ✅ Added
- E2e: `TestRevokedToken_IntrospectRejects` — revoked → 200 `{"active":false}` ✅ Pre-existing (updated in PR #108)

---

## Phase 6 — OIDC Core 1.0

**File:** `rfc/openid-connect-core-1_0.html`

| Section | What to check | Code path |
|---|---|---|
| §3.1.2.1 | `scope` MUST include `openid` for OIDC requests; no ID token without it | `pkg/token/handler.go` line 237 |
| §3.1.3.3 | ID token required claims: `iss`, `sub`, `aud`, `exp`, `iat` | `pkg/token/generate.go` `GenerateIDToken` lines 96-104 |
| §3.1.3.3 | `nonce` MUST be present in ID token if sent in auth request | `pkg/token/generate.go` lines 110-112 |
| §3.1.3.6 | `at_hash` SHOULD be included in ID token from token endpoint | `pkg/token/generate.go` `GenerateIDToken` — uses the left half of the digest for the signing algorithm |
| §3.1.3.7 | `azp` SHOULD be present when ID token has a single audience | `pkg/token/generate.go` lines 115-117 |
| §5.1 | UserInfo standard claims scope-filtered | `pkg/userinfo/handler.go` lines 102-145 |
| §5.3 | UserInfo `sub` MUST match ID token `sub` | `pkg/userinfo/handler.go` — both use `user.ID` / `tok.UserID` |
| §5.4 | Claims in access token must respect scope | `pkg/token/generate.go` — ✅ Fixed (PR #108) |
| §5.4 | MAY include email claims in ID token when `email` scope requested | `pkg/token/generate.go` `GenerateIDToken` — ✅ Added (issue #220) |
| §5.4 | MAY include `given_name`, `family_name` in ID token when `profile` scope requested | `pkg/token/generate.go` `GenerateIDToken` — ✅ Added |
| §5.1.2 | Additional (non-standard) claims MAY be used alongside standard claims; collision-resistant / private names RECOMMENDED | `pkg/userclaim` + `pkg/groupclaim` — individual and group-inherited (`group.claim`) custom claims gated behind `custom_claims` scope; reserved top-level names are rejected on individual writes and filtered on emission; local group names are prefixed; the name pattern also permits namespaced URIs. ✅ Added (issue #388) |
| RFC 9068 §2.2.2 | AS MAY return arbitrary attributes in access tokens for private-subsystem / scope-gated use | `pkg/token/generate.go` `GenerateTokens` — custom claims emitted only when `custom_claims` scope granted; never override a claim already set. ✅ Added (issue #388) |
| §5.1 | Claims with empty values are omitted, not returned as null | `pkg/token/generate.go` `GenerateIDToken` — ✅ Enforced for `given_name`, `family_name` |
| RFC 9068 §2.2 | Access tokens SHOULD NOT carry personal data not needed for authorization | `pkg/token/generate.go` `GenerateTokens` — ✅ `given_name`/`family_name` removed from access token; available via ID token and UserInfo |
| §11 | `offline_access` requires `prompt=consent` | ⏭ Skipped — refresh tokens always issued; `offline_access` is effectively always on |
| §16.14 | `acr` value consistency | `pkg/token/generate.go` — consistently `"1"` in both access and ID tokens ✅ |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §3.1.2.1 | ID token only issued when `openid` scope present | ✅ Verified + annotated (2026-03-30) |
| MUST | §3.1.3.3 | ID token contains `iss`, `sub`, `aud`, `exp`, `iat` | ✅ Verified + annotated (2026-03-30) |
| MUST | §3.1.3.3 | `nonce` echoed in ID token if sent in request | ✅ Verified + annotated (2026-03-30) |
| MUST | §3.1.3.3 | `aud` contains the client_id | ✅ Verified + annotated (2026-03-30) |
| MUST | §5.3 | UserInfo `sub` matches ID token `sub` | ✅ Verified + annotated (2026-03-30) — both use same user ID |
| MUST | §5.4 | Access token claims respect requested scope | ✅ Fixed (PR #108) |
| MAY | §5.4 | Email claims returned in ID token when `email` scope requested | ✅ Added (issue #220) — mirrors Google/Auth0/Okta behavior |
| MAY | §5.4 | `given_name`, `family_name` returned in ID token when `profile` scope requested | ✅ Added — mirrors Google/Keycloak/Auth0 behavior |
| MAY | §5.1.2 | Non-standard custom claims in ID token / access token / UserInfo | ✅ Added (issue #388) — gated behind `custom_claims` scope; reserved names rejected on write |
| SHOULD | §5.1.2 | Collision-resistant / private names for additional claims | ✅ Registered claim names (full IANA JWT Claims registry) rejected on write; namespaced names supported. Bare non-registered names like `tier` are allowed by design (private-subsystem use) |
| SHOULD | §3.1.3.6 | `at_hash` in ID token from token endpoint | ✅ Implemented (2026-04-08) — PR #165 |
| SHOULD | §3.1.3.7 | `azp` present in ID token | ✅ Verified + annotated (2026-03-30) |
| SHOULD | §11 | `offline_access` only with `prompt=consent` | ⏭ Skipped — refresh tokens always issued by design |

**Security Considerations (§16):**
- [x] §16.3: ID token `aud` is set to the `client_id` — verified in `GenerateIDToken` line 98
- [x] §16.6: `nonce` replay prevention — client-side responsibility per spec; server correctly echoes nonce from auth request
- [x] §16.14: `acr` value consistency — standardised to `"1"` in both access token and ID token (was `"password"` in access token before PR #108)

**Discovery cross-check:**
- [x] `userinfo_endpoint` present in `/.well-known/openid-configuration` — verified
- [x] `scopes_supported` lists `openid`, `profile`, `email`, `address`, `phone`, `offline_access`, `groups`, `custom_claims` — verified
- [x] `claims_supported` lists all claims from UserInfo and ID token — verified

**Tests:**
- Unit: `TestGenerateIDToken_WithNonce` — nonce present in claims ✅ Pre-existing
- Unit: `TestGenerateIDToken_WithoutNonce` — nonce absent when empty ✅ Pre-existing
- Unit: `TestGenerateIDToken_ScopeBasedClaims` — profile/email claim filtering ✅ Pre-existing
- Unit: `TestGenerateIDToken_AcrClaimPresent` — acr = "1" ✅ Pre-existing
- Unit: `TestGenerateIDToken_AuthTimeReflectsOriginalLogin` — auth_time correctness ✅ Pre-existing
- Unit: `TestGenerateIDToken_AtHashPresent` — at_hash correctly computed ✅ New (2026-04-08)
- Unit: `TestGenerateIDToken_AtHashAbsentWhenNoAccessToken` — at_hash omitted without access token ✅ New (2026-04-08)
- Unit: `TestGenerateTokens_ScopeFiltering` — access token scope-based claims ✅ Pre-existing
- Unit: `TestGenerateTokens_AcrValue` — access token acr = "1" ✅ Pre-existing
- Unit: `TestHandleUserInfo_ScopeClaims_OpenIDOnly` — openid only, no profile/email claims ✅ Pre-existing
- Unit: `TestHandleUserInfo_ScopeClaims_ProfileOnly` — profile claims present ✅ Pre-existing
- Unit: `TestHandleUserInfo_ScopeClaims_EmailOnly` — email claims present ✅ Pre-existing
- Unit: `TestHandleUserInfo_ScopeClaims_PhoneAndAddress` — phone/address claims ✅ Pre-existing
- E2e: `TestAuthorizationCodeFlow_IDTokenWithNonce` — ID token claims verification + nonce ✅ Enhanced (2026-03-30) — now parses JWT and verifies iss, sub, aud, exp, iat, nonce
- E2e: `TestAuthorizationCodeFlow_NoIDTokenWithoutOpenidScope` — no ID token without openid ✅ Pre-existing

---

## Phase 7 — OIDC Discovery 1.0

**File:** `rfc/openid-connect-discovery-1_0.html`

Note: `revocation_endpoint`, `introspection_endpoint`, and `code_challenge_methods_supported` were already added in Phases 3–5. This phase verifies completeness of all fields and JWKS correctness.

| Section | What to check | Code path |
|---|---|---|
| §3 | Required: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `response_types_supported`, `subject_types_supported`, `id_token_signing_alg_values_supported` | `pkg/wellknown/handler.go` — all present ✅ |
| §3 | `introspection_endpoint` | `pkg/wellknown/handler.go` — ✅ (Phase 5) |
| §3 | `revocation_endpoint` | `pkg/wellknown/handler.go` — ✅ (Phase 4) |
| §3 | `code_challenge_methods_supported` | `pkg/wellknown/handler.go` — ✅ (Phase 3) |
| §3 | `response_types_supported` only lists implemented flows | `pkg/wellknown/handler.go` — only `"code"` ✅ |
| §3 | `issuer` MUST exactly match `iss` in tokens | Both use `config.GetBootstrap().AppAuthIssuer` ✅ |
| §3 | JWKS includes `kty`, `use`, `alg`, `kid` and the public parameters for the key type | `pkg/wellknown/handler.go` `HandleJWKS` ✅ |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §3 | `issuer` exactly matches `iss` claim in all issued tokens | ✅ Verified + annotated (2026-03-30) |
| MUST | §3 | All required metadata fields present | ✅ Verified + annotated (2026-03-30) |
| MUST | §4.3 | `/.well-known/openid-configuration` served at correct path relative to issuer | ✅ Verified (2026-03-30) — route registered in `pkg/cli/start.go` |
| SHOULD | §3 | `userinfo_endpoint`, `scopes_supported`, `claims_supported` present | ✅ Verified (2026-03-30) |
| SHOULD | §3 | `response_types_supported` only lists implemented flows | ✅ Verified + annotated (2026-03-30) — only `"code"` |

**Security Considerations (§5):**
- [x] §5: Discovery document integrity — served over TLS in production; `issuer` URL uses HTTPS in production config
- [x] §5: `issuer` in discovery exactly matches `iss` in tokens — both read `AppAuthIssuer`; verified by `TestHandleWellKnownConfig_IssuerMatchesTokenIss`

**Tests:**
- Unit: `TestHandleWellKnownConfig` — basic endpoint returns expected fields ✅ Pre-existing
- Unit: `TestHandleWellKnownConfigResponse` — key fields present with correct values ✅ Pre-existing
- Unit: `TestHandleWellKnownConfig_GrantTypesSupported` — grant types advertised ✅ Pre-existing
- Unit: `TestHandleWellKnownConfig_RequestParameterNotSupported` — request objects not supported ✅ Pre-existing
- Unit: `TestHandleWellKnownConfig_RFC8414_Endpoints` — introspection, revocation, PKCE ✅ Pre-existing
- Unit: `TestHandleWellKnownConfig_RequiredFields` — all REQUIRED + SHOULD fields present; implicit flow not advertised ✅ Added
- Unit: `TestHandleWellKnownConfig_IssuerMatchesTokenIss` — issuer equals `AppAuthIssuer` ✅ Added
- Unit: `TestHandleJWKS` — basic JWKS response ✅ Pre-existing
- Unit: `TestHandleJWKSResponse` — key fields: `kty`, `alg`, `use`, `kid`, `n`, `e` ✅ Pre-existing

---

## Phase 8 — OIDC RP-Initiated Logout 1.0

**Spec:** https://openid.net/specs/openid-connect-rpinitiated-1_0.html (Final, September 2022)

**Context:** GitHub issue #131 — `POST /oauth2/logout` only accepted Bearer tokens, rejecting `client_secret_basic` and form-encoded params. The root cause was a spec gap: the POST handler was a custom Bearer-only endpoint and did not implement RP-Initiated Logout 1.0 §2, which requires POST to accept the same form-encoded params as GET.

| Section | What to check | Code path |
|---|---|---|
| §2 | OP MUST support GET and POST at the Logout Endpoint | `pkg/session/logout.go` `HandleLogout` (POST) + `HandleRpInitiatedLogout` (GET) |
| §2 | POST uses Form Serialization (same params as GET) | `pkg/session/logout.go` `HandleLogout` → `rpInitiatedLogout` |
| §2 | `id_token_hint` RECOMMENDED, expired tokens accepted | `parseIDTokenHint` verifies the signature and allows expired tokens. Global logout also matches issuer, subject, audience and browser sid. |
| §2 | OP MUST validate it was the issuer of the ID Token | `pkg/session/logout.go` `parseIDTokenHint` — verifies JWT signature against our key |
| §2 | When both identifiers are present, MUST verify they match | `pkg/session/logout.go` checks the authorized party or audience |
| §3 | `post_logout_redirect_uri` MUST have been previously registered | `pkg/session/logout.go` `rpInitiatedLogout` — exact match against `GetPostLogoutRedirectURIs()` |
| §3 | MUST NOT redirect if URI doesn't exactly match | `pkg/session/logout.go` `rpInitiatedLogout` — falls through to `renderLogoutSuccess` |
| §4 | On validation failure, MUST NOT perform post-logout redirection | `pkg/session/logout.go` `rpInitiatedLogout` — invalid supplied hints and `client_id` mismatch return the logout page |
| §2.1 | `end_session_endpoint` in discovery | `pkg/wellknown/handler.go` line 47 |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §2 | Support HTTP GET and POST at Logout Endpoint | ✅ Fixed (2026-04-03) — POST now delegates to shared `rpInitiatedLogout` |
| MUST | §2 | POST uses Form Serialization for same params as GET | ✅ Fixed (2026-04-03) — `HandleLogout` parses form params |
| MUST | §2 | Validate OP was issuer of `id_token_hint` | ✅ Verified + annotated (2026-04-03) — JWT signature verification |
| MUST | §2 | When both `client_id` and `id_token_hint` present, verify `client_id` matches | ✅ Fixed (2026-04-03) — mismatch aborts redirect |
| MUST | §2 | If the End-User confirms, the OP must log out the End-User | ✅ The default scope is the current browser. With `logout_all_sessions`, revoke all of the user’s sessions and tokens atomically. |
| MUST | §2.1 | `end_session_endpoint` in discovery when RP-Initiated Logout is supported | ✅ Pre-existing |
| MUST | §3 | `post_logout_redirect_uri` must be pre-registered | ✅ Verified + annotated (2026-04-03) — exact match against registered URIs |
| MUST NOT | §3 | Must NOT redirect if URI doesn't match a registered value | ✅ Verified + annotated (2026-04-03) — falls through to logout page |
| MUST NOT | §4 | Must NOT redirect when validation fails | ✅ Fixed (2026-04-03) — invalid supplied hints and `client_id` mismatch render the logout page |
| RECOMMENDED | §2 | `id_token_hint` parameter | ✅ Supported but not required |
| RECOMMENDED | §3 | `id_token_hint` when `post_logout_redirect_uri` is included | ✅ Verified — redirect works with `client_id` alone as "other means" per §3 |
| SHOULD | §2 | Accept expired ID tokens when the session is current or recent | ✅ Matching expired ID tokens are accepted. |
| MUST | §2 | Ask the End-User when the hint is absent or does not belong to this login | ⚠️ Partial. Enforced for global logout. The default single-browser mode retains its existing immediate logout behavior. |
| SHOULD | §2 | Ask the End-User whether to log out even with a matching hint | Matching ID tokens permit immediate sign-out. |
| SHOULD | §2 | Treat a sid mismatch as suspect | ✅ Global logout requires confirmation and suppresses the callback on mismatch. |
| OPTIONAL | §2 | `client_id` parameter | ✅ Supported |
| OPTIONAL | §2 | `post_logout_redirect_uri` parameter | ✅ Supported |
| OPTIONAL | §2 | `state` parameter | ✅ Supported — passed through to redirect URI |
| OPTIONAL | §2 | `logout_hint` parameter | ⏭ Not implemented — spec leaves meaning up to OP |
| OPTIONAL | §2 | `ui_locales` parameter | ⏭ Not implemented — single-locale UI |

**Bug Inventory:**

| Severity | Location | Issue | Spec Reference | Status |
|---|---|---|---|---|
| High | `pkg/session/logout.go:32` | `POST /oauth2/logout` only accepts Bearer token; rejects form-encoded RP-Initiated Logout params | RP-Initiated Logout 1.0 §2 | ✅ Fixed (2026-04-03) |
| Medium | `pkg/session/logout.go` | No `client_id` vs `id_token_hint` mismatch validation | RP-Initiated Logout 1.0 §2 | ✅ Fixed (2026-04-03) |

**Security Considerations (§6):**
- [x] §6: Global logout requires a current browser session and either a matching ID token or a short-lived, session-bound confirmation POST.
- [x] §6: The signed-out page describes the completed scope. A registered post-logout redirect still takes precedence.

**Discovery cross-check:**
- [x] `end_session_endpoint` present in `/.well-known/openid-configuration` — pre-existing, verified by `TestHandleWellKnownConfig_RequiredFields`

**Tests:**
- Unit: `TestGlobalLogoutConfirmation`, `TestGlobalLogoutHintBinding`, `TestGlobalLogoutRevalidatesAtConfirmation` cover the opt-in setting, stale sessions, redirect binding, replay and failed revocation.
- Unit: `TestHandleLogout_NoAuthNoParams_ShowsLogoutPage` — POST with no auth or params renders logout page ✅ Updated (was `TestHandleLogoutMissingAuth`)
- Unit: `TestHandleLogoutInvalidToken` — Bearer with invalid JWT → 401 ✅ Pre-existing
- Unit: `TestHandleLogout_BasicAuth_FallsThrough` — Basic Auth falls through to spec path ✅ Updated (was `TestHandleLogoutInvalidAuthFormat`)
- Unit: `TestHandleLogout_ClearsIdpSessionCookie` — Bearer logout clears IdP cookie ✅ Pre-existing
- Unit: `TestHandleLogout_RevokesIdpSessionWithoutCookie` — server-side Bearer logout revokes IdP sessions ✅ Pre-existing
- Unit: `TestHandleLogout_NoIdpSession` — Bearer logout without IdP session ✅ Pre-existing
- Unit: `TestHandleLogout_POST_WithIdTokenHint_DeactivatesSessions` — POST form id_token_hint deactivates sessions (positive) ✅ Added
- Unit: `TestHandleLogout_POST_WithPostLogoutRedirectURI` — POST form redirect with registered URI (positive) ✅ Added
- Unit: `TestHandleLogout_POST_WithPostLogoutRedirectURIAndState` — POST form redirect with state passthrough (positive) ✅ Added
- Unit: `TestHandleLogout_POST_UnregisteredRedirectURI_ShowsLogoutPage` — POST unregistered URI rejected (negative) ✅ Added
- Unit: `TestHandleLogout_POST_BasicAuthWithIdTokenHint` — Basic Auth + id_token_hint works (positive, GitHub #131) ✅ Added
- Unit: `TestHandleLogout_POST_ClearsIdpSessionCookie` — POST clears IdP cookie (positive) ✅ Added
- Unit: `TestRpInitiatedLogout_ClientIdMismatch_NoRedirect` — GET client_id/id_token_hint mismatch (negative) ✅ Added
- Unit: `TestRpInitiatedLogout_ClientIdMismatch_POST_NoRedirect` — POST client_id/id_token_hint mismatch (negative) ✅ Added
- Unit: `TestHandleRpInitiatedLogout_NoParams_ShowsLogoutPage` — GET no params (positive) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_ClearsIdpSessionCookie` — GET clears IdP cookie ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_WithIdTokenHint_DeactivatesSessions` — GET id_token_hint (positive) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_ValidPostLogoutRedirectURI` — GET registered redirect (positive) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_ValidPostLogoutRedirectURIWithState` — GET redirect with state (positive) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_UnregisteredPostLogoutRedirectURI_ShowsLogoutPage` — GET unregistered URI (negative) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_UnknownClientID_ShowsLogoutPage` — GET unknown client (negative) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_ClientIdFromIdTokenHint` — GET client_id resolved from token (positive) ✅ Pre-existing
- Unit: `TestHandleRpInitiatedLogout_InvalidIdTokenHint_StillLoggedOut` — GET invalid hint, graceful (positive) ✅ Pre-existing

---

## Phase 9 — RFC 7591: OAuth 2.0 Dynamic Client Registration

**File:** `rfc/rfc7591.txt`

**Context:** GitHub issue #132 — `POST /oauth2/register` implements dynamic client registration but had never been audited against RFC 7591. Error codes were generic (`invalid_request`) instead of spec-defined, and the `client_id_issued_at` field was missing from responses.

| Section | What to check | Code path |
|---|---|---|
| §2 | Client metadata fields, defaults, unknown field handling | `pkg/client/model.go`, `pkg/client/create.go` |
| §2 | redirect_uris MUST be registered for redirect-based flows | `pkg/client/handler.go` `HandleRegister` |
| §2 | Default grant_types, response_types, token_endpoint_auth_method | `pkg/client/create.go`; authentication type/method resolved together before secret generation (#523) |
| §3 | Registration endpoint MUST accept application/json POST | `pkg/client/handler.go` `HandleRegister` |
| §3.2.1 | Response MUST include client_id, all registered metadata | `pkg/client/create.go`, `pkg/client/model.go` `ClientResponse` |
| §3.2.1 | client_secret_expires_at REQUIRED when secret issued | `pkg/client/model.go` `ClientResponse` (hardcoded 0) |
| §3.2.2 | Error codes: invalid_client_metadata, invalid_redirect_uri | `pkg/client/handler.go` error paths |
| §3.2.2 | Error response: HTTP 400, application/json | `pkg/utils/responses.go` `WriteErrorResponse` |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §2 | A supplied `logo_uri` must point to a valid image file | Autentico validates URL syntax. The browser loads the image and falls back to an initial on failure. The [Account UI policy](security-invariants.md#account-ui-images) leaves registration and discovery unchanged. |
| MUST | §2 | Ignore unrecognized client metadata fields | ✅ Pre-existing — Go json.Decoder silently ignores unknown fields |
| MUST | §2 | Clients using redirect-based flows MUST register redirect_uris | ✅ Pre-existing — redirect_uris required in validation |
| MUST | §3 | Accept HTTP POST with application/json | ✅ Pre-existing |
| MUST | §3.2.1 | Return client_id in registration response | ✅ Pre-existing |
| MUST | §3.2.1 | Returned authentication metadata matches effective registration | ✅ `none` infers public; contradictory create/update metadata rejected; legacy secret requirements preserved (#523) |
| MUST | §3.2.1 | Return all registered metadata in response | ✅ Verified + annotated (2026-04-03) |
| MUST | §3.2.1 | client_secret_expires_at REQUIRED when secret issued | ✅ Pre-existing (hardcoded 0 — no expiration) |
| MUST | §3.2.2 | Return `invalid_client_metadata` for metadata validation errors | ✅ Fixed (2026-04-03) — was `invalid_request` |
| MUST | §3.2.2 | Return `invalid_redirect_uri` for redirect URI errors | ✅ Fixed (2026-04-03) — was `invalid_request` |
| MUST | §3.2.2 | Error response is HTTP 400 with application/json | ✅ Pre-existing |
| SHOULD | §2 | Default grant_types to ["authorization_code"] when omitted | ✅ Pre-existing + annotated (2026-04-03) |
| SHOULD | §2 | Default response_types to ["code"] when omitted | ✅ Pre-existing + annotated (2026-04-03) |
| SHOULD | §2.1 | Ensure grant_types and response_types are consistent | ✅ Pre-existing — both validated against known values |
| MAY | §2 | Default scope when omitted | ✅ Pre-existing — defaults to "openid profile email" |
| MAY | §3.1 | Provision default values for omitted metadata | ✅ Pre-existing — defaults for all major fields |
| OPTIONAL | §3.2.1 | client_id_issued_at in response | ✅ Added (2026-04-03) |
| OPTIONAL | §3.2.1 | client_secret in response (for confidential clients) | ✅ Pre-existing |

**RFC 7592 — Dynamic Client Registration Management (architectural decision):**

Autentico deliberately uses admin bearer tokens (via `AdminAuthMiddleware`) for client management (GET/PUT/DELETE) instead of RFC 7592's per-client `registration_access_token` model. This is a design choice: the client lifecycle is admin-controlled, not self-service.

Consequences:
- No `registration_access_token` in registration response (RFC 7592 §3 REQUIRED — not applicable)
- No `registration_client_uri` in registration response (RFC 7592 §3 REQUIRED — not applicable)
- PUT preserves omitted fields (RFC 7592 §2.2 says omitted = delete — not applicable; admin UI expects partial updates)
- PUT with `is_active=false` reversibly disables a client. DELETE permanently removes the registration on either admin-authenticated route.

| Level | Section | Client deletion requirement | Implementation |
|---|---|---|---|
| MUST | RFC 7592 §2.3 | Return 204 after successful deletion and 403 for forbidden deletion | Both routes return 204 after commit and reject built-in clients with 403. Admin callers get 404 for missing clients and 409 for linked ForwardAuth clients. |
| SHOULD | RFC 7592 §2.3 | Immediately invalidate grants and tokens | The same transaction removes OAuth sessions, tokens, codes, consents and access lists and permanently reserves the ID. |

This is analogous to the existing "public endpoints by design" decision for introspect/revoke (Phase 4/5).

**Bug Inventory:**

| Severity | Location | Issue | Spec Reference | Status |
|---|---|---|---|---|
| Medium | `pkg/client/handler.go:33` | Registration validation errors use `invalid_request` instead of `invalid_client_metadata` | RFC 7591 §3.2.2 | ✅ Fixed (2026-04-03) |
| Medium | `pkg/client/handler.go:38` | Redirect URI errors use `invalid_request` instead of `invalid_redirect_uri` | RFC 7591 §3.2.2 | ✅ Fixed (2026-04-03) |
| Low | `pkg/client/model.go` | Missing `client_id_issued_at` in registration response | RFC 7591 §3.2.1 | ✅ Fixed (2026-04-03) |

**Security Considerations (§5):**
- [x] §5: Registration endpoint is behind admin auth (`AdminAuthMiddleware`) — open registration is not supported, eliminating the open-registration attack surface
- [x] §5: Client secrets are bcrypt-hashed before storage; plaintext returned only once in registration response
- [x] §5: redirect_uris validated as proper URLs — prevents injection of malicious URIs
- [x] §5: All client metadata treated as admin-asserted (admin creates clients, not self-service)

**Discovery cross-check:**
- [x] `registration_endpoint` present in `/.well-known/openid-configuration` — pre-existing

**Tests:**
- Unit: `TestHandleRegister` — happy path registration ✅ Pre-existing
- Unit: `TestHandleRegisterInvalidJSON` — malformed JSON ✅ Pre-existing
- Unit: `TestHandleRegisterMissingFields` — missing required fields ✅ Pre-existing
- Unit: `TestHandleRegisterInvalidRedirectURI` — invalid redirect URI ✅ Pre-existing
- Unit: `TestHandleRegister_RFC7591_UnknownFieldsIgnored` — unknown metadata silently ignored (positive) ✅ Added
- Unit: `TestHandleRegister_RFC7591_InvalidMetadata_ErrorCode` — `invalid_client_metadata` error code (negative) ✅ Added
- Unit: `TestHandleRegister_RFC7591_InvalidRedirectURI_ErrorCode` — `invalid_redirect_uri` error code (negative) ✅ Added
- Unit: `TestHandleRegister_RFC7591_ResponseContainsAllFields` — all required response fields present (positive) ✅ Added
- Unit: `TestHandleRegister_RFC7591_PublicClient_NoSecret` — public client has no secret (positive) ✅ Added
- Unit: `TestHandleUpdateClient_RFC7591_InvalidMetadata_ErrorCode` — update `invalid_client_metadata` (negative) ✅ Added
- Unit: `TestHandleUpdateClient_RFC7591_InvalidRedirectURI_ErrorCode` — update `invalid_redirect_uri` (negative) ✅ Added

---

## Phase 10 — RFC 8414: OAuth 2.0 Authorization Server Metadata

**File:** `rfc/rfc8414.txt` (pre-existing)

**Context:** RFC 8414 defines the OAuth 2.0 authorization server metadata format. It heavily overlaps with OIDC Discovery 1.0 (Phase 7) since both specify the `.well-known` metadata document. This phase verifies that the existing implementation satisfies RFC 8414's requirements and adds RFC 8414 section annotations alongside the existing OIDC Discovery ones.

**Note:** No bugs found. The implementation was fully compliant — this phase is annotations and verification only.

| Section | What to check | Code path |
|---|---|---|
| §2 | REQUIRED: `issuer`, `authorization_endpoint`, `token_endpoint`, `response_types_supported` | `pkg/wellknown/handler.go`, `pkg/model/well_known_config.go` |
| §2 | RECOMMENDED: `scopes_supported` | `pkg/wellknown/handler.go` |
| §2 | OPTIONAL: `jwks_uri`, `registration_endpoint`, `grant_types_supported`, `token_endpoint_auth_methods_supported`, `introspection_endpoint`, `revocation_endpoint`, `code_challenge_methods_supported` | `pkg/wellknown/handler.go` |
| §3 | Metadata available at well-known path; `issuer` must match; zero-element arrays omitted | `pkg/wellknown/handler.go`, `pkg/cli/start.go` route |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §2 | `issuer` REQUIRED (HTTPS, no query/fragment) | ✅ Pre-existing + annotated (2026-04-03) |
| MUST | §2 | `authorization_endpoint` REQUIRED | ✅ Pre-existing + annotated (2026-04-03) |
| MUST | §2 | `token_endpoint` REQUIRED | ✅ Pre-existing + annotated (2026-04-03) |
| MUST | §2 | `response_types_supported` REQUIRED | ✅ Pre-existing + annotated (2026-04-03) |
| MUST | §3 | Metadata served at well-known path | ✅ Pre-existing — `/.well-known/openid-configuration` (§5 permits this suffix) |
| MUST | §3 | `issuer` in response identical to server's issuer identifier | ✅ Pre-existing — verified by `TestHandleWellKnownConfig_RFC8414_IssuerIdentity` |
| MUST | §3 | Zero-element arrays omitted from response | ✅ Pre-existing — all arrays are populated; `omitempty` on optional fields |
| RECOMMENDED | §2 | `scopes_supported` | ✅ Pre-existing + annotated (2026-04-03) |
| OPTIONAL | §2 | `jwks_uri` | ✅ Pre-existing |
| OPTIONAL | §2 | `registration_endpoint` | ✅ Pre-existing |
| OPTIONAL | §2 | `grant_types_supported` (default: authorization_code + implicit) | ✅ Pre-existing — explicitly listed to override default |
| OPTIONAL | §2 | `token_endpoint_auth_methods_supported` (default: client_secret_basic) | ✅ Pre-existing |
| OPTIONAL | §2 | `revocation_endpoint` | ✅ Pre-existing (Phase 4) |
| OPTIONAL | §2 | `introspection_endpoint` | ✅ Pre-existing (Phase 5) |
| OPTIONAL | §2 | `code_challenge_methods_supported` | ✅ Pre-existing (Phase 3) |
| OPTIONAL | §2 | `service_documentation` | ⏭ Not implemented — no documentation URL configured |
| OPTIONAL | §2 | `revocation_endpoint_auth_methods_supported` | ✅ Fixed (appsec-2026-04-07) — `["client_secret_basic","client_secret_post"]` |
| OPTIONAL | §2 | `introspection_endpoint_auth_methods_supported` | ✅ Fixed (appsec-2026-04-07) — `["client_secret_basic","client_secret_post"]` |

**Security Considerations (§6):**
- [x] §6: TLS required for metadata endpoint — enforced at infrastructure level in production
- [x] §6: Issuer identifier in response must match requested — both use `AppAuthIssuer`; verified by tests
- [x] §6: Client MUST verify issuer identity — client-side responsibility per spec

**Tests:**
- Unit: `TestHandleWellKnownConfig_RFC8414_RequiredFields` — all REQUIRED/RECOMMENDED/OPTIONAL fields present, zero-element check ✅ Added
- Unit: `TestHandleWellKnownConfig_RFC8414_IssuerIdentity` — issuer matches server identifier (positive) ✅ Added
- Unit: `TestHandleWellKnownConfig_RFC8414_Endpoints` — introspection, revocation, PKCE endpoints ✅ Pre-existing
- Unit: `TestHandleWellKnownConfig_RequiredFields` — OIDC Discovery required fields ✅ Pre-existing (Phase 7)
- Unit: `TestHandleWellKnownConfig_IssuerMatchesTokenIss` — issuer matches token iss ✅ Pre-existing (Phase 7)

---

## Phase 11 — RFC 6749 §4.4: Client Credentials Grant

**File:** `rfc/rfc6749.txt`

| Section | What to check | Code path |
|---|---|---|
| §4.4 | Client credentials grant overview — M2M flow, no user context | `pkg/token/handler.go` client_credentials case |
| §4.4.2 | Token request: client MUST authenticate; only confidential clients | `pkg/token/handler.go` client auth + type check |
| §4.4.3 | Token response: access_token, token_type required; refresh token SHOULD NOT be included | `pkg/token/handler.go` response construction |
| §5.1 | Token response: Cache-Control no-store, Pragma no-cache | `pkg/token/handler.go` response headers |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §4.4.2 | Client MUST authenticate with the authorization server | ✅ Implemented (2026-04-06) |
| MUST | §4.4.2 | Only confidential clients may use client_credentials | ✅ Implemented (2026-04-06) |
| MUST | §5.1 | Token response includes `access_token`, `token_type` | ✅ Implemented (2026-04-06) |
| MUST | §5.1 | `Cache-Control: no-store` and `Pragma: no-cache` in token response | ✅ Implemented (2026-04-06) |
| SHOULD NOT | §4.4.3 | Refresh token SHOULD NOT be included in response | ✅ Implemented — no refresh token issued (2026-04-06) |

**Security Considerations:**
- [x] §10.1: Only confidential clients can use client_credentials — public clients are rejected
- [x] §10.3: No authorization codes involved — not applicable
- [x] Token has no associated user — `sub` claim set to `client_id`; no session created
- [x] Introspection skips session liveness check for client_credentials tokens

**Discovery cross-check:**
- [x] `grant_types_supported` includes `"client_credentials"` in `/.well-known/openid-configuration`

**Tests:**
- Unit: `TestHandleToken_ClientCredentials_Success` — confidential client → 200, access_token present, no refresh_token, no id_token, sub == client_id ✅ Added
- Unit: `TestHandleToken_ClientCredentials_NoClientAuth` — missing credentials → 401 invalid_client ✅ Added
- Unit: `TestHandleToken_ClientCredentials_PublicClient` — public client → unauthorized_client ✅ Added
- Unit: `TestHandleToken_ClientCredentials_GrantNotAllowed` — grant not in client's grant_types → unauthorized_client ✅ Added
- Unit: `TestHandleToken_ClientCredentials_InvalidScope` — scope not allowed → invalid_scope ✅ Added
- Unit: `TestHandleToken_ClientCredentials_OpenIDScopeStripped` — openid stripped from response scope ✅ Added
- Unit: `TestGenerateClientCredentialsToken` — generation function unit test ✅ Added
- Unit: `TestRemoveScope` — helper function unit test ✅ Added
- Unit: `TestHandleWellKnownConfig_ClientCredentialsGrantType` — discovery includes client_credentials ✅ Added
- E2e: `TestClientCredentials_FullFlow` — register client, get token, introspect → active ✅ Added
- E2e: `TestClientCredentials_TokenRevocation` — get token, revoke, introspect → inactive ✅ Added
- E2e: `TestClientCredentials_BasicAuth` — client_secret_basic authentication ✅ Added
- E2e: `TestClientCredentials_SecretPost` — client_secret_post authentication ✅ Added
- E2e: `TestClientCredentials_ScopeValidation` — invalid scope rejected ✅ Added
- E2e: `TestClientCredentials_NoRefreshToken` — response has no refresh_token ✅ Added
- E2e: `TestClientCredentials_PublicClientRejected` — public client cannot use this grant ✅ Added

---

## Phase 12 — RFC 6819 §5.2.2.3 / RFC 9700 §4.14.2: Refresh Token Rotation

**Files:** `rfc/rfc6819.txt` (OAuth 2.0 Threat Model), RFC 9700 (OAuth 2.0 Security BCP)

| Section | What to check | Code path |
|---|---|---|
| RFC 6819 §5.2.2.3 | Issue new refresh token on each use and invalidate old one | `pkg/token/handler.go` refresh_token case — revokes old token before generating new one |
| RFC 6819 §5.2.2.3 | Detect replay of rotated tokens and revoke token family | `pkg/token/refresh_token.go` `UserByRefreshToken()` — revokes all user tokens on replay |
| RFC 9700 §4.14.2 | Use refresh token rotation for public and confidential clients | `pkg/token/handler.go` — rotation applies to all grant types |
| RFC 9700 §4.14.2 | Detect replay and revoke all tokens in the grant | `pkg/token/refresh_token.go` — revocation check triggers full user token wipe |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| SHOULD | RFC 6819 §5.2.2.3 | Issue new refresh token on each use and invalidate old one | ✅ Implemented (2026-04-07) |
| SHOULD | RFC 6819 §5.2.2.3 | Detect replay of rotated tokens and revoke token family | ✅ Implemented — revokes all user tokens (2026-04-07) |
| SHOULD | RFC 9700 §4.14.2 | Use refresh token rotation | ✅ Implemented (2026-04-07) |
| SHOULD | RFC 9700 §4.14.2 | Detect replay and revoke all tokens in the grant | ✅ Implemented (2026-04-07) |

**Security Considerations:**
- [x] Refresh token is revoked immediately after successful validation but before new token generation
- [x] Replay of a rotated token (already revoked) triggers revocation of ALL non-revoked tokens for that user — forces full re-authentication
- [x] Cookie-only mode (`AuthRefreshTokenCookieOnly`) works with rotation — new cookie is set automatically in the response

**Tests:**
- E2e: `TestRefreshToken_RotationBehavior` — refresh returns new token, old is rejected, replay revokes new token too ✅ Updated
- E2e: `TestRefreshToken_ReplayDetection` — replayed rotated token revokes all user tokens, legitimate user must re-authenticate ✅ Added
- Functional: `token.test.ts` "rotates refresh token" — old token rejected after rotation ✅ Added
- Functional: `token.test.ts` "replay detection revokes all user tokens" — theft mitigation verified ✅ Added

---

## Phase 13 — RFC 8628: Device Authorization Grant

**File:** `rfc/rfc8628.txt`

**Context:** Implements the Device Authorization Grant for headless devices and CLI tools. User verification is handled by the account UI (`/account/device`) which leverages existing OIDC authentication (login, MFA, passkeys) instead of reimplementing auth in the device flow.

| Section | What to check | Code path |
|---|---|---|
| §3.1 | `client_id` REQUIRED, `scope` OPTIONAL, client supports `device_code` grant | `pkg/devicecode/handler.go` `HandleDeviceAuthorization` |
| §3.2 | Response: `device_code`, `user_code`, `verification_uri`, `expires_in` REQUIRED; `verification_uri_complete`, `interval` OPTIONAL; `Cache-Control: no-store` | `pkg/devicecode/handler.go` response construction |
| §3.3 | User verification mechanism — code entry and confirmation; concurrent approve/deny has exactly one winner (HTTP 409 for a stale decision) | `account-ui/src/pages/Device.tsx`, `pkg/account/device.go` |
| §3.4 | Token request: `grant_type`, `device_code` REQUIRED; `client_id` binding | `pkg/token/device_code.go` `handleDeviceCodeGrant` |
| §3.5 | Polling responses: `authorization_pending`, `slow_down` (+5s interval), `access_denied`, `expired_token` | `pkg/token/device_code.go` status switch |
| §3.5 | Device code is single-use — consumed after successful token exchange | `pkg/token/device_code.go`, `pkg/devicecode/update.go` `ConsumeDeviceCode` |
| §4 | `device_authorization_endpoint` in discovery; `grant_types_supported` includes device_code URN | `pkg/wellknown/handler.go`, `pkg/model/well_known_config.go` |

**MUST / SHOULD / MAY compliance:**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| MUST | §3.1 | Confidential clients authenticate as at the token endpoint; public clients send client_id | ✅ Shared Basic/form authentication, inactive-client rejection and matching Basic failure challenge (#514). |
| MUST | §3.1 | Validate client exists and supports `device_code` grant | ✅ Implemented |
| MUST | §3.2 | Response includes `device_code`, `user_code`, `verification_uri`, `expires_in` | ✅ Implemented |
| MUST | §3.2 | Response MUST NOT be cached (`Cache-Control: no-store`, `Pragma: no-cache`) | ✅ Implemented |
| MUST | §3.4 | `grant_type` and `device_code` required in token request | ✅ Implemented |
| MUST | §3.4 | Verify `device_code` was issued to the requesting `client_id` | ✅ Implemented |
| MUST | §3.5 | Return `authorization_pending` while user has not yet responded | ✅ Implemented |
| MUST | §3.5 | Return `slow_down` when polling faster than `interval`; increase interval by 5 seconds | ✅ Implemented |
| MUST | §3.5 | Return `access_denied` when user denies authorization | ✅ Implemented |
| MUST | §3.5 | Return `expired_token` when device code expires | ✅ Implemented |
| MUST | §3.5 | Device code is single-use — reject after successful exchange | ✅ Implemented |
| SHOULD | §3.1 | Validate `scope` against client's allowed scopes | ✅ Implemented |
| SHOULD | §3.1 | Default to client's registered scopes when `scope` omitted | ✅ Implemented |
| OPTIONAL | §3.2 | `verification_uri_complete` with embedded user code | ✅ Implemented (path format: `/account/device/{code}`) |
| OPTIONAL | §3.2 | `interval` in response (default 5 seconds if omitted) | ✅ Implemented |

**Security Considerations (§5):**
- [x] §5.1: User code entropy — 8 characters from 20-char consonant alphabet (~34.6 bits); sufficient for typed codes with short expiration
- [x] §5.2: User code format — `XXXX-XXXX` with hyphen separator for readability; consonants only (no vowels) to avoid forming offensive words
- [x] §5.3: Non-textual verification URI — `verification_uri_complete` enables QR codes; client can display QR for the full URL
- [x] §5.4: Device code entropy — 160 bits (20 bytes hex via `crypto/rand`); high entropy secret
- [x] §5.5: Rate limiting — `slow_down` enforced with progressive interval increase; per-IP rate limiting on all endpoints
- [x] §5.6: Session spying — user must be authenticated before seeing device info; verification happens in authenticated account UI
- [x] Client binding — device code cannot be exchanged by a different client than the one that requested it

**Discovery cross-check:**
- [x] `device_authorization_endpoint` present in `/.well-known/openid-configuration`
- [x] `grant_types_supported` includes `"urn:ietf:params:oauth:grant-type:device_code"`

**Tests:**
- Unit: `TestCreateAndReadDeviceCode` — CRUD lifecycle ✅
- Unit: `TestDeviceCodeByCode_NotFound` — unknown code ✅
- Unit: `TestDeviceCodeByUserCode_NotFound` — unknown user code ✅
- Unit: `TestAuthorizeDeviceCode` — status transition pending → authorized ✅
- Unit: `TestDenyDeviceCode` — status transition pending → denied ✅
- Unit: `TestAuthorizeDeviceCode_NotPending` — cannot authorize non-pending code ✅
- Unit: `TestUpdateLastPolledAt` — polling timestamp update ✅
- Unit: `TestGenerateDeviceCode` — 40-char hex output ✅
- Unit: `TestGenerateUserCode` — 8-char consonant code ✅
- Unit: `TestGenerateUserCode_NoVowels` — no vowels in generated codes ✅
- Unit: `TestFormatUserCode` — XXXX-XXXX formatting ✅
- Unit: `TestNormalizeUserCode` — strip hyphens + uppercase ✅
- Unit: `TestHandleDeviceAuthorization_Success` — happy path, all required fields present ✅
- Unit: `TestHandleDeviceAuthorization_MissingClientID` — missing client_id → 400 ✅
- Unit: `TestHandleDeviceAuthorization_UnknownClient` — unknown client → 400 ✅
- Unit: `TestHandleDeviceAuthorization_GrantTypeNotAllowed` — wrong grant type → 400 ✅
- Unit: `TestHandleDeviceAuthorization_WrongMethod` — GET rejected ✅
- Unit: `TestHandleDeviceAuthorization_InvalidScope` — invalid scope → 400 ✅
- Unit: `TestDeviceCodeGrant_AuthorizationPending` — pending → authorization_pending ✅
- Unit: `TestDeviceCodeGrant_AccessDenied` — denied → access_denied ✅
- Unit: `TestDeviceCodeGrant_ExpiredToken` — expired → expired_token ✅
- Unit: `TestDeviceCodeGrant_Success` — authorized → tokens issued ✅
- Unit: `TestDeviceCodeGrant_MissingDeviceCode` — missing device_code → invalid_request ✅
- Functional: `device-grant.test.ts` "issues device_code and user_code" — endpoint response validation ✅
- Functional: `device-grant.test.ts` "returns authorization_pending when polling" — polling before authorization ✅
- Functional: `device-grant.test.ts` "rejects client without device_code grant" — unauthorized_client ✅
- Functional: `device-grant.test.ts` "rejects unknown client_id" — invalid_client ✅
- Functional: `device-grant.test.ts` "rejects without client_id" — invalid_request ✅
- Functional: `device-grant.test.ts` "rejects invalid device_code" — invalid_grant ✅
- Functional: `device-grant.test.ts` "rejects without device_code field" — invalid_request ✅
- Functional: `device-grant.test.ts` "rejects invalid scope" — invalid_scope ✅
- Functional: `device-grant.test.ts` "discovery includes device_authorization_endpoint" — discovery verification ✅

## Phase 14 — OIDC Back-Channel Logout 1.0

**Spec:** `rfc/openid-connect-backchannel-1_0.html` (Final, incorporating errata set 1)

**Context:** GitHub issue #641. When an IdP session ends, RPs that registered a `backchannel_logout_uri` receive a signed Logout Token server-to-server, so they can end their own sessions without waiting for tokens to expire.

| Section | What to check | Code path |
|---|---|---|
| §2.1 | Discovery advertises `backchannel_logout_supported` / `backchannel_logout_session_supported` | `pkg/wellknown/handler.go` |
| §2.1 | `sid` in ID Tokens identifies the session and matches the Logout Token | `pkg/backchannel/sid.go` `SessionID`, `pkg/token/handler.go` |
| §2.2 | `backchannel_logout_uri` / `backchannel_logout_session_required` registration metadata | `pkg/client/model.go` `validateBackchannelLogoutURI`, `create.go`, `update.go` |
| §2.3 | Track logged-in RPs; send in parallel | `pkg/backchannel/read.go`, `service.go` `Notify` |
| §2.4 | Logout Token claims, signing and `typ` | `pkg/backchannel/service.go` `NewLogoutToken`, `pkg/key/key.go` `Sign` |
| §2.5 | Form-encoded POST; retransmission policy | `pkg/backchannel/service.go` `send` |
| §2.8 | 200 and 204 are success | `pkg/backchannel/service.go` `send` |

**MUST / SHOULD / MAY compliance (OP side):**

| Keyword | Section | Requirement | Status |
|---------|---------|-------------|--------|
| OPTIONAL | §2.1 | `backchannel_logout_supported` in discovery | ✅ Advertised `true` |
| SHOULD | §2.1 | `backchannel_logout_session_supported` in discovery | ✅ Advertised `true` |
| — | §2.1 | When `sid` is supported, it is also included in ID Tokens | ✅ ID tokens from browser logins carry `HMAC(idp_session_id, client_id)`, stable across refresh. Non-browser grants (ROPC) keep the OAuth session row id as `sid` (it changes on refresh); Logout Tokens for those sessions use that row id when `sid` is required or another session is kept, otherwise `sub` only; rows superseded by a refresh (token revoked) are skipped |
| MUST | §2.2 | `backchannel_logout_uri` is an absolute URI | ✅ Validated at registration and update |
| MUST | §2.2 | Query component retained | ✅ The registered URI is used as-is; the token travels in the body |
| MUST NOT | §2.2 | URI includes a fragment | ✅ Rejected with `invalid_client_metadata` |
| SHOULD / MAY | §2.2 | https; http only for confidential clients when the OP allows it | ✅ https always; http only for confidential clients |
| OPTIONAL | §2.2 | `backchannel_logout_session_required` | ✅ Stored; a `sub`-only token is never sent to such a client |
| — | §2.3 | Send logout requests in parallel (encouraged) | ✅ Up to 8 workers with 256 pending targets across all batches |
| REQUIRED | §2.4 | `iss`, `aud`, `iat`, `exp`, `jti`, `events` | ✅ |
| MUST | §2.4 | `events` member value is a JSON object, SHOULD be `{}` | ✅ `{}` |
| MUST | §2.4 | Contains `sub` or `sid` | ✅ Always `sub`; `sid` when the logout is scoped to one IdP session |
| MUST NOT | §2.4 | `nonce` present | ✅ Never set |
| MUST | §2.4 | Signed with the same key as ID Tokens | ✅ Shared `key.Sign` |
| RECOMMENDED | §2.4 / §4.1 | `typ: logout+jwt` | ✅ |
| MUST | §2.5 | HTTP POST, `application/x-www-form-urlencoded`, `logout_token` parameter | ✅ |
| SHOULD NOT | §2.5 | Retransmit except after recoverable errors | ✅ Sent once; failures logged and audited as `backchannel_logout_failed` |
| — | §2.8 | Accept 200 and 204 as success | ✅ |
| — | §4 | Short Logout Token expiry (at most two minutes encouraged) | ✅ 2 minutes |

**Triggers:** every path that ends a browser login notifies RPs after its transaction commits: default RP-initiated logout, account and admin IdP session revocation, idle and max-age expiry (all through `idpsession.DeactivateWithCascade`), plus global RP-initiated logout, admin deactivate/delete, "revoke all sessions", "sign out other sessions", password change and password reset (through `pkg/user` and `pkg/passwordreset`). User-wide revocation sends one `sub`-only token per RP (§2.4: all of the user's sessions) unless the RP requires `sid`; revocation that keeps the caller's session sends only `sid`-scoped tokens and never the kept login's `sid`. Admin deactivation of a single OAuth session row does not notify. RPs holding a browser-login `sid` issued before the upgrade or before a CSRF key rotation will not match until they refresh or sign in again; password-grant `sid` values are unaffected. Deliveries run at most 8 at a time process-wide.

**Discovery cross-check:**
- [x] `backchannel_logout_supported` and `backchannel_logout_session_supported` — `TestDiscoveryAdvertisesBackchannelLogout`

**Tests:**
- Unit: `pkg/backchannel` — Logout Token claims, `typ`, no `nonce`, unique `jti`, `sub`/`sid` rules, target selection, POST shape and retained query, 204, no retry, no redirects, audited failures
- Unit: `pkg/client/backchannel_test.go` — URI validation (positive and negative), create/update/clear, DCR error code
- Unit: `TestDeactivateWithCascade_NotifiesBackchannelRPsOnce`
- `TestNotifyConcurrentBatchesDrainAndRestart` verifies successful delivery across concurrent batches and worker restarts.
- `TestBackchannelBoundedDelivery` verifies overflow auditing, local revocation and password reset under saturation, and cancellation at the drain deadline.
- E2E: `TestBackchannelLogout_RPInitiatedLogoutNotifiesRP` verifies the current browser sid. `TestBackchannelLogout_AllDevices` verifies two browsers and both RP notification modes.
- E2E: `TestBackchannelLogout_AdminDeactivateUserNotifiesRP` — `sub`-only token

## RFC 6238 — TOTP replay resistance

| Requirement | Section | Implementation |
|---|---|---|
| MUST NOT accept a second successful use of the same OTP | §5.2 | `pkg/mfa/totp_replay.go`: persistent per-enrollment timestep, atomically consumed across browser login, password grants, account actions, and setup confirmation |
| Define a bounded time-skew policy | §5.2, §6 | Six-digit SHA-1, 30-second periods, ±1 timestep; every matching timestep must exceed the last successful one; advance the watermark to the newest match |
| Local account-removal policy | OIDC Core §3.1.2.3 / RFC 6238 §5.2 | The Account UI submits password confirmation (when set) and a separate fresh TOTP code; isolated Playwright coverage enrolls, rejects invalid/reused credentials, removes TOTP and signs in again (#622). |

Regression coverage includes sequential, concurrent and cross-path replay, enrollment and replacement, fresh timesteps, clock skew, and persistence failures. Discovery capabilities are unchanged.

## WebAuthn registration policy

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST | WebAuthn §7.1 | Verify registration responses in the RP's account creation flow | ✅ Real attestation verification; self-signup/client override and auth-mode checks at begin and finish (#465). |
| Local policy | Login form submission | With `auth_mode=passkey_only`, form submission invokes the configured passkey flow | ✅ Enter uses the passkey button action, cancels pending conditional mediation, and never submits password login (#637). Discovery and endpoint contracts are unchanged. |
| Local policy | Email verification | Do not issue a session or authorization code before required email verification | ✅ Passkey signup and both passkey login paths resume verification until the address is verified (#465). |
| Local policy | RFC 6265 §4.1.2.5–6 | Protect browser registration ownership | ✅ Short-lived host-only HttpOnly cookie; pending-account reclamation checks ownership/expiry and completed credentials in a transaction (#465). |

## Forwarding header trust

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| Security consideration | RFC 7239 §8.1 | Clients can forge forwarding claims; accept only a validated trusted proxy chain | ✅ Network peer by default; explicit proxy CIDRs; right-to-left X-Forwarded-For traversal stops at the first untrusted hop (#464). |

## Encrypted TOTP enrollment storage

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| SHOULD | RFC 6238 §5.1 | Protect stored shared secrets against unauthorized access | ✅ AES-256-GCM encrypts persisted seeds with a separate persistent bootstrap key; ciphertext authenticates the owning user and format version (#444). |
| MUST NOT | RFC 6238 §5.2 | Do not accept a previously successful timestep | ✅ Encryption and migration preserve the existing conditional replay watermark; changed enrollments cannot reuse stale forms (#444). |

## Refresh client authentication

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST | RFC 6749 §6 / §10.4 | Authenticate confidential clients and preserve refresh-token client binding | ✅ Refresh requires a registered active client with the refresh grant; confidential clients authenticate using the shared request helper. Unbound historical tokens and client mismatches are rejected (#466). |

## Concurrent grant redemption

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST / SHOULD | RFC 6749 §4.1.2 | Reject repeated code exchange; revoke previously issued grant tokens where possible | ✅ Conditional single-use claim commits with token/session insertion. Replay follows browser-session linkage across refresh rotation; legacy unlinked codes use a user/client fallback (#467). |
| Security consideration | RFC 6749 §6 / §10.4 | Rotate refresh tokens without allowing concurrent forks | ✅ One conditional claim and replacement token/session insertion in the same transaction; failed issuance rolls back, and existing replay revocation applies (#467). |
| Security consideration | RFC 8628 §3.5 | An approved device code must not issue multiple token sets | ✅ Only an authorized, unconsumed code can win the issuance transaction; pending, denied and consumed codes cannot win (#467). |

## Shared enrolled-TOTP attempt budget

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| Security consideration | RFC 4226 §7.3 / RFC 6238 §5.2 | Throttle online OTP guesses across login sessions | ✅ Browser MFA, password grants and TOTP removal share a persistent five-failure account budget. Valid codes are rejected during cooldown; new challenges and password success cannot reset it (#469). |
| MUST NOT | RFC 6238 §5.2 | Do not accept a previously successful timestep again | ✅ The shared budget verifier retains the existing atomic per-user replay watermark; removal verifies the password before consuming a code (#469). |

## Atomic recovery and browser MFA redemption

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| Security guidance | OWASP Forgot Password Cheat Sheet, General Security Practices / User Resets Password | Reset tokens must be single-use; invalidate existing sessions after reset | ✅ Conditional reset-token consumption, password update and OAuth/IdP session invalidation commit together; failed writes or commits roll back all changes (#456). |
| Security consideration | RFC 6238 §5.2 / RFC 4226 §7.3 | Reject replay and exhausted authentication challenges | ✅ One eligible, unchanged browser challenge can be consumed; expiry is rechecked under the writer lock, and no authenticated state is issued before successful consumption (#456). |

## Introspection token expiry

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST | RFC 7662 §4 | Check the presented token's expiry | ✅ Access and refresh credentials are checked against their own stored expiry; a valid partner token cannot extend an expired credential (#459). |
| Optional field semantics | RFC 7662 §2.2 | `exp` identifies when the presented token expires | ✅ Active responses report the expiry of the matching access or refresh token (#459). |

## Opaque state in callback queries

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST | RFC 6749 §3.1.2 / §4.1.2 | Retain registered callback query parameters and return the exact state value using form encoding | ✅ Password login, SSO, consent approval/denial, authorization errors and browser MFA merge encoded response values into callback queries, matching passkey, federation and email-verification callbacks (#477). |
| Required response semantics | RP-Initiated Logout 1.0 §2–3 | Return supplied opaque state to the registered post-logout callback | ✅ GET and POST logout encode state as one query value and preserve existing query parameters; malformed registered URLs do not redirect (#477). |

## Verification resend account privacy

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| Security guidance | OWASP Authentication, Authentication Responses / Forgot Password, Forgot Password Request | Use account-neutral responses and avoid SMTP latency revealing account eligibility | ✅ Authorized resend requests use the same sent page and randomized-delay policy across account states and storage failures; email delivery runs asynchronously after nonblocking capacity admission and token storage (#478). |
| Security consideration | RFC 6749 §10.6 | Do not email verification links with unvalidated authorization parameters | ✅ Signature and current client/redirect/scope/PKCE checks still run before account lookup, token storage or email dispatch (#478). |

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST | RFC 5321 §4.5.3.2 | Provide timeout mechanisms for SMTP commands | ✅ Connection setup and each SMTP operation have separate 30-second limits; stalled connections close and resend capacity is released (#478). |

## Redirect wildcard compatibility boundary

| Level | Reference | Requirement | Status |
|-------|-----------|-------------|--------|
| MUST | RFC 6749 §3.1.2.3 / RFC 9700 §2.1 | Compare registered redirect URIs exactly | Exact registrations retain byte-for-byte matching. The explicitly registered single-segment wildcard remains a local conformance-test compatibility extension, rather than RFC 9700 exact-match mode. Prefer exact registrations in production (#476). |
| Local extension policy | RFC 3986 §2.3 / §5.2.4 | Keep the variable path component inside its registered boundary | ✅ One nonempty unreserved segment; reject traversal, escaping, separators and query/fragment injection. Literal scheme/host/path/query bytes remain fixed. Registration and runtime enforce the same pattern shape (#476). |

Refresh rotation retains revoked token records and their original OAuth sessions until both access and refresh lifetimes plus cleanup retention have elapsed, preserving replay detection after access expiry (RFC 6749 §6; RFC 9700 §4.14.2). Existing session metadata is extended during cleanup without reactivating revoked state.

Browser registration policy is resolved from the current OAuth client (RFC 6749 §2). Signup and trusted-device behavior use explicit per-client overrides; SSO auto-login applies that client's idle limit alongside OIDC Core §3.1.2.1 prompt/max_age rules. MFA continuation uses the stored challenge client rather than a request-supplied replacement.

Introspection authorization (RFC 7662 §2.1, §2.3, §4): confidential clients authenticate with a secret; public `client_id` values do not authorize inspection. Admin bearer callers require the admin API audience and current admin role, plus normal credential/session liveness. Client ownership isolation remains enforced for confidential callers. Discovery advertises client-secret Basic/post methods.

Last-admin availability policy (#481): demotion, deactivation and deletion preserve at least one non-deactivated administrator through a writer-serialized transaction, including self-service and approved deletion. Denials return `409 last_active_admin` without side effects. This is an Autentico policy, following OWASP Authorization Cheat Sheet §Validate the Permissions on Every Request / §Exit Safely when Authorization Checks Fail; OAuth does not prescribe an administrator-count rule.

Account deletion (#480) follows OWASP Authentication Cheat Sheet §Require Re-authentication for Sensitive Features and §Logging and Monitoring: immediate deletion requires current-password confirmation with atomic account-level lockout accounting and per-IP throttling, and records an attributed audit event when enabled. The deletion transaction rechecks the confirmed credentials and live caller token/session so a prior password reset or revocation rejects an in-flight request. Passwordless accounts require admin review; token issuance time is not accepted as fresh authentication. This is account security policy, not an OAuth protocol requirement.

Federation network policy (#475) follows OWASP SSRF Prevention Cheat Sheet §IP address / §Domain name: validate the actual resolved connection target before dialing for discovery, token and JWKS requests, including redirects and DNS changes. This deployment restriction is an Autentico security policy, not an OAuth requirement; private provider endpoints are blocked by default.

Magic-link account limits (#470) follow OWASP Authentication Cheat Sheet §Login Throttling / §Account Lockout: email requests share a per-account cooldown, and replacements preserve the failed-code count and original deadline across clients. Five incorrect codes exhaust both link and code until the window expires. Issuance is writer-serialized and atomic; cleanup must preserve used budget rows until their parsed expiry instant. These are application security policies, not OAuth requirements.

## Shared browser authentication and local MFA

| Level | Reference | Requirement | Status |
|---|---|---|---|
| MUST | OIDC Core §3.1.2.3 | Authenticate the end user before issuing an authorization response | ✅ All browser primary methods share current-client validation and local MFA enforcement, including signup, email verification, named/discoverable passkeys and federation. No SSO session or code precedes required MFA (#468). |
| MUST | OIDC Core §3.1.2.4 | Obtain required end-user authorization before issuing a code | ✅ Every primary login and verified MFA continuation applies per-client consent before code issuance (#468). |
| Local policy | OIDC Core §3.1.2.3 / WebAuthn Level 3 §5.8.6 | Do not infer local MFA completion from enrollment, upstream login or preferred passkey UV | ✅ Passkeys and federation are primary credentials. Browser sessions record completed MFA evidence; SSO and direct consent require that evidence to satisfy current local policy. Email links preserve the existing duplicate-email-OTP exception without bypassing TOTP (#468). |

### Consent request binding and authentication freshness (#471)

| Level | Specification | Requirement | Implementation |
|---|---|---|---|
| MUST | RFC 6749 §3.1.2 / §3.3 / §4.1.1; RFC 7636 §4.4.1 | Validate redirect, client, code flow, scopes and PKCE before authorization | Consent GET/POST validate current registration and a short-lived browser-bound continuation. |
| MUST | OIDC Core §3.1.2.1 / §3.1.2.3–4 | Honor prompt, authentication age and required consent | Signed controls survive browser login; consent rechecks MFA and idle/absolute/request age. Silent requests return login_required or consent_required without UI. |
| MUST | OIDC Core §2 / §12.2 | Preserve original authentication time when issuing or refreshing tokens | Consent/SSO use session authentication; access, ID and signed refresh tokens preserve auth_time across rotations while iat records issuance. Unrecoverable legacy context requires reauthentication. |
| MUST | RFC 6749 §3.1.1 / §4.1.2.1; RFC 7591 §2 | Reject unimplemented response types | Authorization rejects every non-code response before SSO/login; registration, update and admin forms accept only code (#513). SSO also checks the authorization_code grant allowlist (#527). |

### OAuth client credential transports and challenges (#514, #516, #529)

| Level | Specification | Requirement | Implementation |
|---|---|---|---|
| MUST | RFC 6749 §2.3 / §2.3.1 / §5.2 | Use one authentication mechanism; body credentials cannot come from the URI | Shared authentication rejects URI, duplicate and conflicting credentials and malformed Basic fallback. |
| MUST | RFC 6749 §2.3.1 | Reverse form encoding of Basic credentials before authentication | Decode each component once; token grant bindings and claims use the resolved client ID. |
| MUST | RFC 6749 §5.2 / RFC 6750 §3 | Challenge failed header authentication with the matching scheme | Basic client failures and missing-client 401s include Basic challenges; invalid revocation bearer credentials use Bearer. |

## Request objects by reference

| Keyword | Section | Requirement | Status |
|---|---|---|---|
| OPTIONAL metadata | OIDC Discovery §3 | Omission of request_uri_parameter_supported implies true | Explicit false is always emitted; raw JSON tests distinguish false from omission (#520). |
| MUST | OIDC Core §6.2 / §3.1.2.6 | Reject an unsupported request_uri with request_uri_not_supported | Authorize rejects before login/SSO after trusted client and callback checks, with no request-object fetch or code issuance (#520). |
| MUST | RFC 6749 §3.1 | Treat empty parameter values as omitted | Empty and bare request_uri remain valid ordinary authorization requests (#520). |

## Authorization response modes

| Keyword | Section | Requirement | Status |
|---|---|---|---|
| OPTIONAL metadata | OIDC Discovery §3 | Declare implemented response modes rather than implying query and fragment | Explicit response_modes_supported lists only query (#521). |
| Protocol behavior | OAuth Response Modes §2.1 | Code responses default to query encoding | Omitted/empty and explicit query requests retain query-encoded results; POST-to-GET retains explicit query (#521). |
| MUST | RFC 6749 §4.1.2.1 | Unsupported parameter values return invalid_request | Unsupported response modes fail before login/SSO with no code issuance; registered query and state are retained (#521). |

## Federation login CSRF and upstream nonce

| Keyword | Section | Requirement | Status |
|---|---|---|---|
| MUST | RFC 9700 §2.1 / §4.7.1, RFC 6749 §10.12 | Bind the authentication callback to the initiating user agent and prevent replay | Signed ten-minute flows require a separate host-only HttpOnly cookie and one persistent record; wrong browsers do not consume the owner's flow (#473). |
| MUST | OIDC Core §3.1.3.7 | Validate the nonce sent upstream in the verified ID token | Independent FlowID nonce is checked before local user/account changes; the original RP nonce remains unchanged (#473). |
| Local atomicity policy | RFC 9700 §4.7.1 | Consume one callback before trusting its upstream result | Acquire SQLite's writer, recheck expiry, delete exactly one state/browser match and commit before network requests. Failed commits roll back/discard safely; replay fails after restart (#473). |

Routine schema 19 adds the expiry-indexed flow table without changing existing credentials or enrollment. CLI/start black-box tests cover both journal modes, data preservation, partial-DDL rollback and retry; real two-instance HTTP tests reproduce the prior attack and verify browser mismatch, concurrent callbacks, independent flows and restart persistence.

Revocation bearer authorization (RFC 6750 §5.2 / §3.1): the admin audience and current admin role are both required. Audience and role rejection return a Bearer insufficient_scope challenge; ordinary client revocation still enforces ownership (#539).


## ForwardAuth proxy integration (#580)

ForwardAuth is a proxy integration, not an advertised OAuth grant or discovery extension. Its internal login uses the existing authorization-code flow: RFC 6749 §4.1.2/§4.1.3 single-use, client-bound and redirect-bound codes; RFC 7636 §4.6 S256 verification; RFC 9700 §4.7 browser correlation and §4.11 validated return destinations. Same-issuer redemption creates only an app session. RFC 7239 §8.1 forwarding trust is enforced against the immediate peer before accepting original-host/protocol metadata. OIDC Core §3.1.2.3 existing login, MFA, account and session-freshness policy governs both completion and later checks. Noninteractive requests stay denied; nginx uses 2xx/401/403 status checks with separate browser redirect handling. No discovery capabilities or accepted OAuth credential transports change.


## Cross-domain ForwardAuth (#581)

The [protocol decision](forward-auth-cross-domain.md) extends the same code/PKCE/browser-cookie flow to exact registered HTTPS origins on unrelated sites. RFC 9700 §2.1 exact callback registration and §§4.7/4.11 browser/destination binding still apply. RFC 6749 §4.1.2 single-use expiry and RFC 7636 §4.6 verification remain atomic with app-session creation. Secure, host-only SameSite=Lax cookies accompany top-level GET redirects; production IdP/app hostnames differ because RFC 6265 §8.5 cookies do not isolate ports. No new grant, discovery capability, table or cookie transport is added.

| Requirement | Implementation / validation |
|---|---|
| MUST explicitly authorize callback destinations | Admin registers each canonical exact origin; no wildcard or shared-site inference |
| MUST bind completion to browser, app and transaction | Existing encrypted flow cookie, state, nonce, PKCE and code/client/callback checks; wrong-browser/app/code regressions |
| MUST enforce single use, expiry and revocation | Existing writer transaction and parent-linked app sessions; concurrent/restart/expiry/revocation black-box suite |
| MUST keep credentials out of protected backend requests | Reserved callback bypasses backend; filtered cookies and clean redirect; recorded real backend assertions |
| SHOULD work without third-party cookies | Full real-proxy suite on unrelated sites with explicit browser blocking and a SameSite=None negative control |


## Configurable cookie names (#575)

RFC 6265 §4.1.1 token syntax is checked for new name/prefix settings before bootstrap publication; invalid or colliding namespaces fail startup. Configuration changes names only: RFC 6265 §§4.1.2.4–6 path, Secure and HttpOnly semantics stay intact. Existing host-prefixed browser bindings and HTTPS ForwardAuth cookies retain Secure, Path=/ and no Domain; supplied base names cannot weaken prefix requirements. Default names remain unchanged, while configured names govern setting, reading and deletion. CSRF tokens and browser-bound authorization/passkey proofs still require their matching configured cookie. ForwardAuth withholds current and historical default credential names from backend requests (RFC 6265 §8.5 cookies do not isolate ports). No OAuth grant, discovery or schema capability changes.

## Federation claim admission (#579)

| Keyword | Section | Requirement | Status |
|---|---|---|---|
| MUST | OIDC Core §3.1.3.7 | Validate the upstream ID token and requested nonce before using its claims | Existing verifier and nonce check precede the shared claim matcher. |
| MUST | RFC 7519 §4 / OIDC Core §2 | Compare case-sensitive claim names without implicit coercion | Literal top-level lookup; strict string/boolean types; missing/null/wrong types fail even negative operators. |
| Local policy | OIDC Core §3.1.2.3 | Apply configured provider admission requirements before local authentication side effects | Current JSON rules apply to new and linked identities before account/link/session/code creation. Invalid policies fail closed; denials expose no comparison values. |

This optional local admission policy adds no OIDC discovery capability or grant. Schema 22 is additive; existing providers default to no requirements. The admin draft tester uses the same matcher but never verifies JWTs or issues credentials. Existing sessions and other authentication methods remain outside this policy. See [the decision and limits](federation-claim-requirements.md).

### Group-inherited custom claims (#586)

| Requirement | Implementation |
|---|---|
| OIDC Core §5.1.2: additional private claims MAY accompany standard claims | Group-local string claims emit as literal `group.claim` keys; individual full-name matches override them; reserved top-level claims stay protected. With `merge_group_claims`, inherited claims emit under local names as sorted string arrays (#593). |
| OIDC Core §5.3.2 / §5.4: additional UserInfo claims and scope-controlled release | One effective resolver serves access tokens, ID tokens, and live UserInfo only under the existing `custom_claims` scope. Discovery and `groups` scope remain unchanged. |
| Local feature contract | `rfc/group-custom-claims.md`; routine migration 23, admin CRUD/UI, value-free auditing, current-data resolution, JWT snapshot semantics. |

### Client access restriction (#609)

| Keyword | Section | Requirement | Status |
|---|---|---|---|
| MUST | RFC 6749 §4.1.2.1 | Report a server-side refusal of the authorization request with `access_denied` on the redirect | Browser login, SSO (including `prompt=none`) and consent redirect with `access_denied` and the original `state`; no session, consent or code is created. |
| MUST | RFC 6749 §5.2 | Reject a grant the authorization server will not honor with `invalid_grant` | `authorization_code`, `refresh_token`, `password` and device code grants recheck access before issuance. |
| MUST | RFC 8628 §3.5 | Keep device polling semantics | A refused approval leaves the request `authorization_pending`; issuance is still rechecked at the token endpoint. |
| Local policy | n/a | Restricted clients admit listed users or members of any listed group | `client.CheckUserAccess`; empty lists with restriction on admit nobody; applies to built-in admin/account clients too. |

No discovery capability, scope or grant changes. Routine schema 24. Contract: `rfc/client-access.md`.

## Password entry usability

| Spec | Level | Requirement | Status |
|---|---|---|---|
| NIST SP 800-63B §5.1.1.2 | SHOULD | Offer an option to display the entered secret | Implemented on server password pages and account password forms; masked by default, per-field toggles, no persisted visibility |

This UI behavior introduces no protocol endpoints or discovery metadata.

## Admin signup invitations

| Basis | Requirement | Implementation |
|---|---|---|
| Local signup policy | Personal and shared invitations MUST enforce revocation, expiry, address binding and remaining uses at registration. | A conditional writer transaction creates one ordinary account per use. Only an email-delivered personal invite verifies its bound address. See [signup invitations](signup-invites.md). |
| RFC 6749 §4.1.1 and RFC 7636 §4 | Invited signup MUST preserve the account client's normal authorization and PKCE checks. | The account UI starts authorization with prompt=create. Invites add no grant type or discovery metadata. |

## Optional ECDSA signing

| Specification | Requirement | Status |
| --- | --- | --- |
| RFC 7518 §3.4 | ES256 MUST use P-256 and SHA-256. ES384 MUST use P-384 and SHA-384. | Implemented for access, ID and back-channel logout tokens |
| RFC 7518 §6.2.1 / RFC 7517 §9.2 | EC public keys MUST include `crv` and full-width base64url `x` and `y` coordinates. Private key material MUST remain confidential. | JWKS exposes only public parameters |
| RFC 8725 §3.1 | Each key MUST be bound to one algorithm. | Startup requires a valid persistent key matching the selected curve. Token verification accepts only the configured algorithm. |
| OIDC Core §3.1.3.6 | ID tokens SHOULD include `at_hash` when issued with an access token. | Left half of SHA-256 for ES256 or SHA-384 for ES384, base64url encoded |
| [OIDC Discovery §3](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata) | `id_token_signing_alg_values_supported` MUST include RS256. | ECDSA-only installations advertise only their selected algorithm and do not meet this requirement. RS256 remains the default. |

`TestECDSAInstallation` in `tests/quantum` verifies discovery, JWKS, access and ID
token signatures, `at_hash` and UserInfo with a fresh installation of each curve.

## Optional ML-DSA-65 signing

The planned `draft-ietf-cose-dilithium` was published as **RFC 9964 (May 2026)**.
Implementation follows that published standard, particularly §§3–5; the AKP,
`alg: ML-DSA-65` and `pub` representations remain as planned.

| Specification | Requirement | Status |
| --- | --- | --- |
| FIPS 204 §§5.2,5.3 | Pure ML-DSA-65 signing/verification; empty context; hedged signing | Implemented, opt-in at init |
| RFC 9964 §§3–5 | MUST publish AKP public keys with alg and base64url pub; MUST NOT publish priv | Implemented |
| RFC 9964 §4 | Seed private key MUST contain 32 bytes | Implemented in internal PEM format |
| RFC 8725 §3.1 | MUST verify algorithms and match key type | Startup requires a valid persistent key for the configured algorithm. Token verification enforces the same algorithm. |
| OIDC Discovery §3 / Core §15.1 | RS256 MUST be supported | Default RS256 compliant; ML-DSA-only mode intentionally deviates and is not OIDC-conformant |

Black-box coverage: `go test -p 1 -v ./tests/quantum` builds the CLI, creates fresh
installations via init, onboards an admin, runs Authorization Code + PKCE,
independently verifies signatures from JWKS, checks UserInfo/introspection,
refresh, logout, algorithm confusion and startup mismatch rejection.

The ID-token `at_hash` digest follows the [OpenID Connect Token Hash Algorithm
Implementer's Guide 1.0 draft 00 §2](https://openid.net/specs/openid-connect-token-hash-algorithms-1_0.html#section-2):
RS256 and ES256 use SHA-256, ES384 uses SHA-384 and ML-DSA-65 uses 64-byte SHAKE256 output, each truncated to
its left half before base64url encoding. Published example vectors are unit tested.


## Opt-in credential hashing

| Specification | Requirement | Status |
| --- | --- | --- |
| OWASP Password Storage §Argon2id / RFC 9106 §3.1 | Use Argon2id version 19 with a unique salt and an appropriate memory/time profile | Opt-in: 19 MiB, two passes, one lane, 16-byte random salt, 32-byte tag |
| OWASP Password Storage §bcrypt | Preserve verification of legacy bcrypt credentials | Implemented for passwords and client secrets, independent of the selected write algorithm |
| Local credential hashing policy §§1–3 | Keep bcrypt default; no automatic rehash; reject unsupported PHC parameters before expensive work | Implemented; no protocol/discovery/schema changes. See [credential hashing](credential-hashing.md). |

## Optional read-only LDAP profile

See [LDAP implementation and limits](ldap.md). These TCP listeners add no
OAuth grant, HTTP route, Swagger operation or OIDC discovery metadata.

| Requirement | Level | Implementation |
|---|---|---|
| RFC 4511 §4.14 and RFC 4513 §3, StartTLS before password authentication | MUST | Explicit upgrade or implicit TLS, no plaintext credentials accepted |
| RFC 4513 §§4–5.1, reset identity on bind and support anonymous state | MUST | Per-connection state, service-only search |
| RFC 4513 §5.1.2, disallow nonempty name with empty password | SHOULD | Rejected |
| RFC 4511 §§4.1.11, 4.5, critical controls and scoped searches | MUST | Reject unsupported critical controls, apply scope, selection and limits |
| RFC 2307 §2.2 and RFC 2798 §2.2, directory projection | MAY | POSIX accounts and groups, inetOrgPerson, stable numeric IDs |

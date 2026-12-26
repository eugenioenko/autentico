# Autentico OAuth 2.0 / OIDC Identity Provider

[![Go Version](https://img.shields.io/badge/go-1.23+-blue.svg)](https://golang.org/dl/)
[![License](https://img.shields.io/badge/license-AGPL--v3-blue.svg)](LICENSE)

**Auténtico is a self-contained OAuth 2.0 / OpenID Connect (OIDC) Identity Provider built with Go. It handles the full authentication lifecycle — login, MFA, passkeys, sessions, token issuance, and admin — in a single binary backed by SQLite. No external database, no infrastructure dependencies, no ceremony.**

<p align="center">
  <img src="assets/autentico-demo.webp" alt="Auténtico first-run onboarding and admin UI">
</p>

<p align="center">
  <em>From an empty directory to a running identity provider.<br>
  Onboarding, self-signup, registering a client, 2FA enrollment, and the audit log.<br>
  <a href="assets/autentico-demo.mp4">Same walkthrough as an MP4 →</a></em>
</p>

Identity infrastructure is typically complex to operate: a separate database to provision and back up, a cache tier, a worker queue, multiple services to keep running, and credentials to rotate. Auténtico takes a different approach. The entire IdP — authentication, token issuance, session management, and the admin UI — runs as one Go binary backed by a single SQLite file. You deploy one thing and it works. If you have multiple projects, point them all at one instance and centralize your users, sessions, and security in one place.

Auténtico implements OAuth2 and OpenID Connect correctly. It is not a simplified or non-standard subset. Authorization Code + PKCE, refresh tokens, token introspection, OIDC discovery, RS256-signed JWTs, WebAuthn/passkeys, TOTP, and email OTP are all standard-compliant. The simplicity is operational, not protocol-level.

**Correctness is verified through 1,800+ tests, RFC-by-RFC compliance audits, official OIDC conformance tests, and full-flow load testing.**

---

## Documentation

Access the full documentation at [getautentico.dev](https://getautentico.dev)

## Live Demo

Try Autentico instantly: [Launch a Live Demo](https://demo.getautentico.dev/launch)

_Each demo session provisions a dedicated, ephemeral Autentico instance—isolated for your use, with all data and configuration automatically purged after 24 hours. No shared state, no persistence, no surprises._

## Using Autentico?

We'd love to hear from you — what you're protecting, what's working, what's missing.
[Share your use case in Discussions](https://github.com/eugenioenko/autentico/discussions/113)

---

## Why Auténtico?

Most production identity systems require you to operate multiple services before users can log in. A typical self-hosted setup involves a database server, a cache, a queue, and the identity service itself — each with its own configuration, backup requirements, and failure modes.

Auténtico removes that stack:

- **Single binary** — one executable, no sidecars, no process manager complexity
- **Embedded SQLite** — no separate database server; the entire state lives in one file
- **No external infrastructure** — no Redis, no Postgres, no message queues
- **Built-in admin UI** — a React dashboard compiled into the binary; nothing to deploy separately
- **Standards-compliant OAuth 2.0 / OIDC** — relying parties configure themselves automatically via OIDC Discovery; tokens are signed with RS256 by default and can be verified locally

The operational surface area is a binary and a `.env` file. That is a meaningful reduction in the things that can break.

The tradeoff is scale ceiling: SQLite serializes writes, and a single binary can't span multiple hosts. For most teams running internal tools, small-to-mid-sized applications, or self-hosted services, these constraints never become relevant. When they do, they're the right kind of problem to have.

---

## Who Auténtico Is For

Auténtico is a good fit for:

- **Small teams and startups** that need OAuth2/OIDC for their product but don't want to operate a full identity platform
- **Internal tools and self-hosted applications** where simplicity and low maintenance overhead matter more than enterprise-scale features
- **Developers evaluating OIDC** who want a running, real implementation to work against rather than a mock
- **Side projects and indie developers** who need user authentication without depending on a third-party service or running a heavy stack
- **CI and test suites** that need a real OIDC provider as a test fixture — Autentico starts in ~375ms, making fresh-server-per-test practical without Docker or mocks

It is not designed for organizations that require horizontal scaling of the auth tier, active-active multi-region deployments, or enterprise compliance features (SCIM, LDAP federation, custom authorization policies). Those requirements point to a different class of identity platform.

---

## Table of Contents

- [Why Auténtico?](#why-auténtico)
- [Who Auténtico Is For](#who-auténtico-is-for)
- [Features](#features)
- [Tech Stack](#tech-stack)
- [Architecture Overview](#architecture-overview)
- [Getting Started](#getting-started)
- [Configuration](#configuration)
  - [Bootstrap Settings (.env)](#bootstrap-settings-env)
  - [Global Settings (Runtime)](#global-settings-runtime)
  - [Per-Client Overrides](#per-client-overrides)
- [Authentication Modes](#authentication-modes)
- [Multi-Factor Authentication](#multi-factor-authentication)
- [Trusted Devices](#trusted-devices)
- [Admin UI](#admin-ui)
- [Account UI](#account-ui)
- [Endpoints](#endpoints)
- [Supported Grant Types](#supported-grant-types)
- [Client Interaction Examples](#client-interaction-examples)
- [Security Considerations](#security-considerations)
- [Deployment & Operations](#deployment--operations)
  - [Kubernetes (Helm)](#kubernetes-helm)
- [Testing](#testing)
- [Use as a Test Fixture](#use-as-a-test-fixture)
- [API Documentation](#api-documentation)
- [Contributing](#contributing)
- [License](#license)

---

## Features

### Standards & Protocol

- **OIDC Discovery** — publishes `/.well-known/openid-configuration` so relying parties auto-configure without hardcoding endpoints
- **JWK Set** — exposes public signing keys at `/oauth2/.well-known/jwks.json` for independent token verification
- **JWT Signing** — RS256 by default, with ES256, ES384 and experimental ML-DSA-65 available for new installations. The private key never leaves the IdP
- **Authorization Code Flow + PKCE** (RFC 7636, S256 enforced by default) — the right default for web and native apps; federation validates registered clients, redirect URIs, scopes, and PKCE before issuing codes
- **Authorization request validation** — signed continuation parameters are checked against the current client, callback URI, scopes, and PKCE before signup, email verification, magic-link login, and passkey authentication.
- **Code-only authorization responses** — authorization and client registration support only `response_type=code`; implicit and hybrid response types are rejected.
- **Federation claim requirements** — optional per-provider string/boolean equality and Go regex rules, enforced on verified ID tokens before account linking or login. Admin rule builder and read-only draft tester share the login matcher.
- **Federation login CSRF protection** — short-lived browser bindings and atomic single-use state survive restarts; independent upstream nonces prevent response injection.
- **Authorization response modes** — discovery advertises query encoding; unsupported modes are rejected before login or SSO.
- **Authorization request objects** — discovery explicitly disables `request_uri`; unsupported request objects are rejected before login or SSO.
- **PKCE validation** — authorization rejects unsupported methods and methods without a challenge before login or SSO code issuance; all browser flows share the same PKCE policy. An omitted method means `plain`, rejected by default S256 enforcement.
- **Token grant errors** — unsupported grants return `unsupported_grant_type`; missing grants remain `invalid_request`, and client grant restrictions remain `unauthorized_client`.
- **OAuth client authentication** — confidential device clients authenticate at issuance and polling. Protocol endpoints accept one Basic or body credential set, decode OAuth Basic correctly, reject URI/ambiguous credentials, and return matching authentication challenges.
- **Atomic grant redemption** — authorization codes, device codes and refresh tokens have one winning exchange. Credential consumption and token/session storage commit together; failed storage leaves the credential available for retry.
- **Refresh client authentication** — every refresh identifies the issuing client; confidential clients authenticate with their secret. Inactive clients, disallowed refresh grants, mismatched clients and unbound historical tokens are rejected.
- **Resource Owner Password Credentials** — supported for legacy client compatibility (see [ROPC note](#on-ropc-support)); required email verification also applies to non-admin password grants
- **Refresh Token Grant** — long-lived sessions without re-authentication
- **Token Introspection** (RFC 7662) — for resource servers to validate opaque tokens
- **Token Revocation** (RFC 7009) — explicit token invalidation; privileged bearer revocation requires the admin audience and current admin role
- **UserInfo Endpoint** — standard OIDC identity claims
- **Back-Channel Logout** (OIDC Back-Channel Logout 1.0) — clients with a `backchannel_logout_uri` receive a best-effort, signed Logout Token server-to-server when a user's browser session or account access ends (logout, session revocation, expiry, deactivation, password reset; not single OAuth session deactivation). Autentico delivers up to 8 notifications concurrently and queues up to 256 more. It records overflow as a delivery failure. ID tokens from browser logins carry a per-client `sid` that stays the same across refreshes; password-grant clients should keep the `sid` from the latest ID token
- **Keycloak-compatible paths** — `/oauth2/protocol/openid-connect/token` and `/oauth2/protocol/openid-connect/userinfo` are registered alongside standard paths, easing migration from Keycloak

### Authentication

- **Invite-only signup** — admins can issue personal links, email invitations through SMTP, or reusable shared links with use limits and expiration. Manage and revoke invitations under **Users → Signup invites**. The audit log records link rotation and email delivery separately on retry.

- **Password visibility** — accessible show/hide controls on sign-in, signup, reset, onboarding and account password forms; masked by default
- **Read-only LDAP** (opt-in) lets legacy clients search selected users and groups and verify passwords over LDAPS or StartTLS. See [LDAP setup](https://getautentico.dev/configuration/bootstrap/#read-only-ldap).
- **Three auth modes** — `password`, `password_and_passkey`, or `passkey_only` — switchable at runtime without restart
- **Passkeys (WebAuthn)** — hardware-backed FIDO2 authentication via platform authenticators and security keys; passkey-only mode supports signup without passwords
- **Passkey signup policy** — self-signup and client overrides apply at ceremony start and completion. Required email verification precedes sessions and authorization codes; registration is rate-limited and bound to the initiating browser.
- **TOTP MFA** — time-based one-time passwords with in-browser QR code enrollment (no out-of-band enrollment link required)
- **TOTP attempt budget** — five failed verifications lock enrolled TOTP across browser login, password grants and removal. Fresh challenges and successful password checks do not reset the budget.
- **Single-use recovery and MFA** — concurrent requests can redeem a password reset link or browser MFA challenge only once. Password reset commits the new password and OAuth/SSO session invalidation together.
- **Email OTP MFA** — one-time codes delivered via SMTP
- **Trusted Devices** — after MFA, users can mark a device as trusted for a configurable period, skipping MFA on return visits
- **Account Lockout** — configurable failed-attempt threshold and lockout duration, with admin unlock capability
- **SSO Sessions (IdP Sessions)** — persistent sessions across browser restarts with configurable idle timeout; returning users skip the login page entirely

### User & Client Management

- **Dynamic client registration** — register and manage OAuth2 clients (confidential and public) via REST API or Admin UI. Authentication method `none` infers a public client when type is omitted; contradictory authentication metadata is rejected. Existing confidential clients keep their secrets.
- **Per-client configuration overrides** — token TTLs, allowed audiences, self-signup, session idle timeout, and trusted device settings can be tuned per client without touching global defaults
- **Self-signup** — optionally allow end users to register accounts on the login page, globally or per client
- **User CRUD** — full user lifecycle management with role support (`user`, `admin`)
- **Custom claims** — assign custom string claims to users and groups; group claims are inherited as `group.claim`, or optionally merged into arrays under their local names, with individual claims taking precedence; emitted into the ID token, access token, and UserInfo response when the `custom_claims` scope is granted
- **Client access restriction**: limit a client to listed users and members of listed groups; enforced on login, SSO, consent, every user grant, device approval and ForwardAuth. The audit log identifies changes to restrictions and allowlists without listing members.
- **User groups** — organize users into groups; group names are emitted as a `groups` claim when the `groups` scope is granted
- **Client lifecycle** — deactivate and reactivate clients with the status toggle or PUT. DELETE permanently removes the registration and its grants while preserving audit history.
- **Account self-service** — users can manage their own profile, security settings, sessions, passkeys, MFA, and connected providers via the built-in Account UI

### Operations

- **Built-in Admin UI** — a React dashboard embedded into the binary at build time; zero separate deployments
- **Runtime settings** — most configuration lives in the database and can be updated via the Admin UI without restarting the server
- **Background cleanup** — a configurable background goroutine purges expired tokens, sessions, auth codes, MFA challenges, and passkey challenges; the retention window is tunable, and OAuth token/session rows survive through both token lifetimes for refresh and replay detection
- **Graceful shutdown** — SIGTERM handling drains in-flight requests before exit
- **Guided onboarding** — first-run setup flow that bootstraps the admin account; the server surfaces the onboarding URL at startup until complete
- **Docker-ready** — multi-stage Dockerfile produces a slim Debian image with a single binary; put your own reverse proxy in front for TLS

---

## Tech Stack

| Layer       | Choice                        | Rationale                                                     |
| ----------- | ----------------------------- | ------------------------------------------------------------- |
| Language    | Go 1.26                       | Single-binary deployment, strong concurrency, type safety     |
| Database    | SQLite (`modernc.org/sqlite`) | No CGo, no external server, sufficient for IdP write patterns |
| JWT Signing | RS256 (default), ES256, ES384 or ML-DSA-65 | Asymmetric — relying parties verify without holding secrets   |
| WebAuthn    | `go-webauthn/webauthn`        | Standards-compliant FIDO2/WebAuthn implementation             |
| TOTP        | RFC 6238 compliant            | Compatible with Google Authenticator, Authy, 1Password, etc.  |
| CSRF        | `gorilla/csrf`                | Protects browser-facing form endpoints                        |
| Admin UI    | React + yarcl (Vite)          | Embedded into the binary via `go:embed`                       |
| Testing     | Testify + in-memory SQLite    | Isolated, fast unit and integration tests                     |
| Docs        | Swagger/OpenAPI               | Interactive API reference                                     |

---

## Architecture Overview

### Package Structure

Each package in `pkg/` owns a vertical slice of IdP functionality. The convention is consistent: `model.go` for types, `handler.go` for HTTP, `create/read/update/delete.go` for database operations, `service.go` for business logic.

| Package             | Role                                                                             |
| ------------------- | -------------------------------------------------------------------------------- |
| `pkg/authorize`     | Authorization endpoint — renders login page, validates client and redirect URI   |
| `pkg/login`         | Login form submission, credential validation, MFA challenge creation             |
| `pkg/mfa`           | MFA challenge verification, TOTP enrollment, email OTP delivery                  |
| `pkg/passkey`       | WebAuthn registration and authentication ceremony handlers                       |
| `pkg/trusteddevice` | Trusted device token issuance and cookie management                              |
| `pkg/token`         | Token endpoint — authorization code exchange, refresh, revocation                |
| `pkg/session`       | OAuth2 session lifecycle and admin session management                            |
| `pkg/idpsession`    | IdP-level SSO sessions — cross-request browser sessions                          |
| `pkg/client`        | OAuth2 client registration, CRUD, and authentication                             |
| `pkg/user`          | User identity management — CRUD, authentication, lockout                         |
| `pkg/groupclaim`    | Group custom claims — admin CRUD, inherited through membership                    |
| `pkg/userclaim`     | Custom per-user claims — CRUD and token/UserInfo embedding                        |
| `pkg/signup`        | Self-service user registration flow                                              |
| `pkg/onboarding`    | First-run admin account creation                                                 |
| `pkg/appsettings`   | Runtime settings — DB persistence, loading into config                           |
| `pkg/introspect`    | Token introspection endpoint                                                     |
| `pkg/userinfo`      | UserInfo endpoint                                                                |
| `pkg/wellknown`     | OIDC discovery document and JWKS                                                 |
| `pkg/middleware`    | CORS, CSRF, logging, admin auth, audience validation                             |
| `pkg/cleanup`       | Background goroutine for expired record purging                                  |
| `pkg/account`       | Account self-service API and embedded React Account UI (from `pkg/account/dist`) |
| `pkg/admin`         | Embedded Admin UI (static files + stats handler)                                 |
| `pkg/config`        | Bootstrap and runtime configuration                                              |
| `pkg/db`            | SQLite initialization, schema, and incremental migrations                        |
| `pkg/key`           | Persistent signing key loading and JWK Set generation                                |

### Architecture Philosophy

Auténtico treats operational simplicity as a first-class design goal. Each architectural decision is evaluated against the question: does this reduce or increase the operational burden on the person running this?

Eliminating the external database eliminates an entire category of failure modes. There is no connection pool to tune, no managed service to provision, no separate credential rotation for the database layer, and no network partition between the IdP and its storage. The result is an IdP you can run anywhere a Go binary runs — a VM, a container, a Raspberry Pi, a developer laptop.

The codebase is deliberately un-clever. Each package does one thing. There are no frameworks beyond the standard library, no abstraction layers that obscure what a request actually does. New contributors and future maintainers should be able to read any handler and understand the complete request lifecycle without jumping through multiple layers of indirection.

### Why SQLite

SQLite is an intentional architectural choice. For identity workloads at this scale, the write serialization limit (~500 sustained writes/sec) represents approximately 50,000 logins/hour — more than most deployments will ever approach. In exchange, you get zero operational overhead: no connection pool, no network partition, no separate credential management.

When load characteristics genuinely justify migration, the `pkg/db` boundary makes that tractable. Until then, the operational simplicity is worth considerably more than theoretical headroom.

**Observed performance** — full PKCE auth code flow (authorize → login → token → introspect → refresh), 60s sustained load, 8 cores, single process, SQLite WAL mode with read/write connection pool:

| Concurrency | Error rate | Login p95 | Token p95 | Assessment |
|-------------|-----------|-----------|-----------|------------|
| 20 VUs | 0% | 248ms | 300ms | Comfortable — imperceptible to users |
| 100 VUs | 0% | 1.19s | 1.56s | Sustained load — fully functional |
| 200 VUs | 0% | 2.37s | 2.94s | Moderate pressure — noticeable but acceptable |
| 500 VUs | 0% | 5.76s | 7.34s | Stress ceiling — degraded experience |

In practice, "200 concurrent logins" corresponds to **20,000–40,000 daily active users** under a typical enterprise login distribution (morning peak, sessions lasting hours). The failure mode at high concurrency is graceful queuing — no errors, just latency — because SQLite's busy timeout absorbs write contention rather than returning errors.

See [`stress/README.md`](stress/README.md) for the full methodology and how to reproduce these numbers.

### Choosing a JWT signing algorithm

New installations default to **RS256**. To use ECDSA, choose **ES256** (P-256) or **ES384** (P-384) when creating `.env`.

```bash
autentico init --signing-algorithm ES256
```

For first-run auto-setup, use `AUTENTICO_JWT_SIGNING_ALG=ES384 autentico start --auto-setup`. One key and algorithm apply to all clients for access, ID and back-channel logout tokens. Discovery advertises the selected algorithm and JWKS publishes its public key. Refresh tokens continue to use HS256. Changing algorithms on an existing installation is unsupported.

**Upgrading an existing installation?** Verify that `AUTENTICO_PRIVATE_KEY` contains your persistent signing key. Startup now stops before opening the database if the key is missing, unreadable, unsupported or incompatible with the selected algorithm. `init` and `start --auto-setup` generate a signing key only when creating a new `.env`.

Keep RS256 for [OIDC Discovery conformance](https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata). Check that every relying party supports your chosen algorithm before opting into ECDSA or experimental `ML-DSA-65`. Most third-party OIDC libraries cannot verify ML-DSA-65 tokens. Autentico’s ForwardAuth, introspection, UserInfo and embedded UIs support all four algorithms.

### Why RS256 over HS256

Symmetric signing (HS256) requires every party that verifies a token to also hold the signing secret. As relying parties multiply, so does the secret distribution problem. RS256 keeps the private key exclusively with Auténtico; relying parties verify independently using the public JWKS. This is the correct architecture for an IdP regardless of scale.

### On ROPC Support

The Resource Owner Password Credentials grant is deprecated in OAuth 2.1. It is supported here deliberately to maintain backward compatibility with legacy clients and tooling that teams may already depend on. If you are building something new, use the Authorization Code flow. ROPC support can be restricted to specific clients by not granting them the `password` grant type during registration.

---

## Getting Started

The full setup requires three commands: initialize configuration, start the server, and complete onboarding in the browser. No database to provision, no external services to configure.

### Prerequisites

- Go 1.26.12 or later
- `make` (optional, for Makefile targets)
- Node.js 20+ and `pnpm` (only if building the Admin UI from source)

### Quick Start (pre-built binary)

Download the latest binary from [GitHub Releases](https://github.com/eugenioenko/autentico/releases), then:

```bash
# Generate .env with RSA key, TOTP encryption key, CSRF secret, and token secrets
./autentico init

# Create the first admin account (or use the browser at /onboard after starting)
./autentico onboard --username admin --password yourpassword --email admin@example.com

# Start the server
./autentico start
```

To use configuration from another location, run `./autentico start --env-file /path/to/.env`. Pass the same `--env-file /path/to/.env` to `migrate` and `onboard` to use that configuration and database. Environment variables override file values. With `--auto-setup`, a missing file is created at that path; its parent directory must exist. Relative database paths still resolve from the current working directory.

The `onboard` command creates the admin account headlessly — useful for CI/CD, Docker, and automated deployments. Credentials can also be passed via environment variables (`AUTENTICO_ADMIN_USERNAME`, `AUTENTICO_ADMIN_PASSWORD`, `AUTENTICO_ADMIN_EMAIL`). Alternatively, start the server first and visit `http://localhost:9999/onboard/` to complete setup in the browser.

To fetch admin-API tokens from scripts (integration tests, CI/CD), pass `--enable-admin-password-grant` on `autentico onboard` (or set `AUTENTICO_ENABLE_ADMIN_PASSWORD_GRANT=true`). This seeds the `autentico-admin` client with the `password` (ROPC) grant so `POST /oauth2/token` with `grant_type=password` can issue admin tokens headlessly. If you onboard via the browser wizard instead, add the `password` grant afterwards from the Admin UI (Clients → `autentico-admin`). MFA and account lockout still apply.

### Building from Source

**1. Clone the repository**

```bash
git clone https://github.com/eugenioenko/autentico.git
cd autentico
```

**2. Build**

```bash
# Build Admin UI + Go binary (requires pnpm)
make build

# Build Go binary only (reuses UI assets from a previous make build)
make build-go
```

**3. Initialize configuration**

```bash
./autentico init
# Or with a custom URL:
./autentico init --url https://auth.example.com
```

This generates a `.env` file with a fresh RSA private key, TOTP encryption key, CSRF secret, and token signing secrets. The RSA key is embedded as a base64-encoded PEM; the separate TOTP key is base64-encoded random 32-byte material. Re-running `init` on an existing `.env` adds only a missing TOTP key and preserves other settings and secrets.

**4. Start the server**

```bash
./autentico start
```

The server starts on port 9999 and prints the key URLs (server, admin, well-known, authorize, token) to stdout.

**5. Complete onboarding**

If this is a fresh database, the startup output shows an **ONBOARDING** URL (e.g., `http://localhost:9999/onboard/`). Open it and fill in your administrator credentials. The URL is shown on every startup until onboarding is complete.

### Local development sample data

Run `make fresh` to reset the local database and `.env`, rebuild, and start the server with HTTP development cookies and rate limiting disabled. In another terminal:

```bash
make seed
```

The Node.js script uses the normal APIs to create an admin plus 100 users with realistic names and profiles, 12 groups with memberships and claims, 24 OAuth clients, 6 disabled federation providers, 12 protected apps, 15 CORS origins, 8 pending deletion requests, real sessions and tokens (including revoked ones), consent grants, 8 TOTP enrollments, and audit history. Protected apps also create their associated OAuth clients. Sample URLs and emails use `.test` domains.

Sign in at `http://localhost:9999/admin/` with **admin / Password123!**. Sample user **alex.anderson** and the other generated users share that password; eight accounts also have TOTP enabled for UI testing. Repeat runs reuse named records and sample sessions, while the seeder's admin sign-in and API updates append normal audit history.

Use `make seed BASE_URL=http://localhost:19999` for another local port (the server's application URL must match). The script accepts loopback origins only. `make test-seed` runs unit checks and seeds an isolated real server twice to check the data and repeat-run behavior. No extra Node.js packages are needed.

---

## Configuration

Auténtico uses a three-layer configuration system, ordered from most to least immutable:

```
.env (bootstrap)  →  settings table (runtime)  →  clients table (per-client)
     immutable            hot-reloadable               per-audience
```

### Bootstrap Settings (.env)

These are infrastructure-level settings read once at startup. Changing them requires a server restart. Generated by `autentico init`.

| Variable                         | Description                                                    | Default                 |
| -------------------------------- | -------------------------------------------------------------- | ----------------------- |
| `AUTENTICO_APP_URL`              | Base URL (used to derive issuer, domain, port)                 | `http://localhost:9999` |
| `AUTENTICO_APP_OAUTH_PATH`       | Path prefix for OAuth2 endpoints                               | `/oauth2`               |
| `AUTENTICO_DB_FILE_PATH`         | SQLite database file path                                      | `./autentico.db`     |
| `AUTENTICO_LDAP_ENABLED` | Start the optional read-only LDAP server | `false` |
| `AUTENTICO_LDAP_LISTEN_ADDR` / `AUTENTICO_LDAPS_LISTEN_ADDR` | StartTLS / implicit TLS addresses. An empty value disables that listener | `:389` / `:636` |
| `AUTENTICO_LDAP_TLS_CERTIFICATE` / `AUTENTICO_LDAP_TLS_PRIVATE_KEY` | Base64 PEM certificate chain and TLS key | Empty |
| `AUTENTICO_LDAP_BASE_DN` | Directory root with users and groups OUs | `dc=autentico,dc=local` |
| `AUTENTICO_LDAP_BIND_DN` / `AUTENTICO_LDAP_BIND_PASSWORD_HASH` | Search service DN and single-quoted bcrypt hash | Empty |
| `AUTENTICO_LDAP_ALLOWED_GROUPS` | Required list of visible groups whose active members may bind, comma-separated. User binds cannot satisfy MFA | Empty |
| `AUTENTICO_JWT_SIGNING_ALG`      | Installation signing algorithm, set when creating `.env`        | `RS256`                 |
| `AUTENTICO_PRIVATE_KEY`          | Required base64-encoded PEM matching the signing algorithm     | _(generated by init)_   |
| `AUTENTICO_CREDENTIAL_HASH_ALG` | Hash new user passwords and client secrets with `bcrypt` or opt-in `argon2id`; verification accepts both, without login rehashing | `bcrypt` |
| `AUTENTICO_TOTP_ENCRYPTION_KEY` | Required persistent base64-encoded 32-byte TOTP encryption key; generated by init | _(generated by init)_ |
| `AUTENTICO_ACCESS_TOKEN_SECRET`  | Required bootstrap secret, separate from the JWT signing key   | _(generated by init)_   |
| `AUTENTICO_REFRESH_TOKEN_SECRET` | HMAC secret for refresh token signing                          | _(generated by init)_   |
| `AUTENTICO_CSRF_SECRET_KEY`      | Secret for CSRF token generation                               | _(generated by init)_   |
| `AUTENTICO_CSRF_COOKIE_NAME` | CSRF cookie name | `_gorilla_csrf` |
| `AUTENTICO_TRUSTED_DEVICE_COOKIE_NAME` | Trusted-device cookie name | `autentico_trusted_device` |
| `AUTENTICO_FEDERATION_COOKIE_NAME` | Federation browser-cookie base name (automatic secure `__Host-` prefix) | `autentico_federation` |
| `AUTENTICO_SIGNUP_INVITE_COOKIE_NAME` | Signup invitation cookie base name (automatic secure `__Host-` prefix) | `autentico_signup_invite` |
| `AUTENTICO_PASSKEY_REGISTRATION_COOKIE_NAME` | Passkey-registration cookie base name (automatic secure `__Host-` prefix) | `autentico_passkey_registration` |
| `AUTENTICO_FORWARD_AUTH_COOKIE_PREFIX` | App-session/flow cookie prefix (automatic `__Host-` for HTTPS apps) | `autentico_fa_` |
| `AUTENTICO_CSRF_SECURE_COOKIE`   | Require Secure flag on CSRF cookie                             | `true`                  |
| `AUTENTICO_REFRESH_TOKEN_COOKIE_ONLY` | **Opt-in security enhancement.** Delivers the refresh token as an `HttpOnly` cookie instead of in the JSON response body, preventing JavaScript (including XSS) from reading it. Non-standard — only enable if your client reads the refresh token from a cookie. | `false` |
| `AUTENTICO_IDP_SESSION_SECURE`   | Require Secure flag on IdP session cookie                      | `true`                  |
| `AUTENTICO_JWK_CERT_KEY_ID`      | Key ID (`kid`) in the JWK Set                                  | `autentico-key-1`       |
| `AUTENTICO_TRUSTED_PROXIES` | Comma-separated proxy CIDRs allowed to supply client IPs via X-Forwarded-For; empty uses network peer | _(empty)_ |
| `AUTENTICO_RATE_LIMIT_RPS`       | Sustained requests/sec per IP on auth endpoints (0 = disabled) | `5`                     |
| `AUTENTICO_RATE_LIMIT_BURST`     | Burst size for the per-second limiter                          | `10`                    |
| `AUTENTICO_RATE_LIMIT_RPM`       | Sustained requests/min per IP (long-term cap)                  | `20`                    |
| `AUTENTICO_RATE_LIMIT_RPM_BURST` | Burst size for the per-minute limiter                          | `20`                    |
| `AUTENTICO_ANTI_TIMING_MIN_MS`  | Minimum random delay (ms) on auth responses to prevent timing-based user enumeration (0 + 0 = disabled) | `50` |
| `AUTENTICO_ANTI_TIMING_MAX_MS`  | Maximum random delay (ms); must be > min, otherwise disabled   | `150`                   |

> In production, set all `*_SECURE` flags to `true` once you have TLS.

### Global Settings (Runtime)

These live in the `settings` database table and are loaded into memory at startup. They can be updated via the Admin UI or `PUT /admin/api/settings` without restarting the server — changes take effect on the next request.

| Setting Key                      | Description                                            | Default          |
| -------------------------------- | ------------------------------------------------------ | ---------------- |
| `access_token_expiration`        | Access token lifetime                                  | `15m`            |
| `refresh_token_expiration`       | Refresh token lifetime                                 | `720h` (30 days) |
| `authorization_code_expiration`  | Auth code lifetime                                     | `10m`            |
| `access_token_audience`          | JWT `aud` claim (JSON array)                           | `[]`             |
| `auth_mode`                      | `password` \| `password_and_passkey` \| `passkey_only` | `password`       |
| `require_mfa`                    | Require MFA for all users                              | `false`          |
| `mfa_method`                     | `totp` \| `email`                                      | `totp`           |
| `trust_device_enabled`           | Allow users to bypass MFA on trusted devices           | `false`          |
| `trust_device_expiration`        | Trusted device token lifetime                          | `720h` (30 days) |
| `sso_session_idle_timeout`       | IdP session idle timeout (`0` = disabled); resets on login and token refresh | `4h`             |
| `sso_session_max_age`            | Absolute max session lifetime (`0` = disabled)         | `720h` (30 days) |
| `allow_self_signup`              | Allow end users to register their own accounts         | `false`          |
| `account_lockout_max_attempts`   | Failed logins before account lock                      | `5`              |
| `account_lockout_duration`       | How long the account stays locked                      | `15m`            |
| `passkey_rp_name`                | WebAuthn relying party name shown to users             | `Autentico`      |
| `cleanup_interval`               | How often expired records are purged                   | `6h`             |
| `cleanup_retention`              | Minimum age for a record to be eligible for cleanup    | `24h`            |
| `validation_min_username_length` | Minimum username length                                | `4`              |
| `validation_max_username_length` | Maximum username length                                | `64`             |
| `validation_min_password_length` | Minimum password length                                | `6`              |
| `validation_max_password_length` | Maximum password length                                | `64`             |
| `validation_username_is_email`   | Require username to be a valid email format            | `false`          |
| `validation_email_required`      | Require email field at registration                    | `false`          |
| `smtp_host`                      | SMTP server hostname                                   | _(empty)_        |
| `smtp_port`                      | SMTP server port                                       | `587`            |
| `smtp_username`                  | SMTP authentication username                           | _(empty)_        |
| `smtp_password`                  | SMTP authentication password                           | _(empty)_        |
| `smtp_from`                      | From address for outbound email                        | _(empty)_        |
| `account_allow_https_images`     | Allow images from any HTTPS host across the Account UI. For stricter privacy, [serve logos through nginx or Caddy](https://getautentico.dev/deployment/reverse-proxy/#application-logos). | `false` |
| `theme_title`                    | Page title shown on login/MFA pages                    | `Autentico`      |
| `theme_logo_url`                 | URL to a logo image displayed on login page            | _(empty)_        |
| `theme_css_inline`               | Inline CSS injected into login page `<style>`          | _(empty)_        |
| `theme_css_file`                 | Path to a CSS file loaded at runtime                   | _(empty)_        |
| `footer_links`                   | JSON array of `{label, url}` links for login footer    | `[]`             |

### Per-Client Overrides

Each registered client can override a subset of global settings. Unset fields fall through to the global value — there is no need to repeat the default. Overrides are managed via the client registration API or Admin UI.

| Field                           | Description                                                     |
| ------------------------------- | --------------------------------------------------------------- |
| `access_token_expiration`       | Token lifetime for this client's tokens                         |
| `refresh_token_expiration`      | Refresh token lifetime for this client                          |
| `authorization_code_expiration` | Auth code TTL                                                   |
| `allowed_audiences`             | Additional `aud` values in tokens for this client               |
| `allow_self_signup`             | Override self-signup in both the login page and signup submission |
| `sso_session_idle_timeout`      | Override idle timeout for this client's login page (not enforced by the background cleanup sweep, which uses the global value) |
| `trust_device_enabled`          | Override password/magic-link MFA bypass and device creation for this client |
| `trust_device_expiration`       | Trust duration for this client's users                          |

---

## Authentication Modes

Auténtico's `auth_mode` setting controls which credential types are accepted. It can be changed at runtime.

| Mode                   | Behavior                                                                                                                                                                      |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `password`             | Standard username + password. MFA is applied on top if `require_mfa` is true.                                                                                                 |
| `password_and_passkey` | Users can authenticate with either password or a registered passkey. Password flow optionally includes MFA.                                                                   |
| `passkey_only`         | Password authentication is disabled. Users authenticate exclusively with passkeys; Enter in the username field starts passkey login. New users can sign up when self-signup is enabled. |

---

## Multi-Factor Authentication

When `require_mfa` is `true`, all users must complete an MFA step after password authentication, unless they are on a trusted device.

**TOTP**

- Users who have not yet enrolled are shown a QR code on their next login
- The QR code can be scanned with any TOTP app (Google Authenticator, Authy, 1Password, Bitwarden, etc.)
- Once enrolled, TOTP is required on every subsequent login (unless on a trusted device)
- Each authenticator code can be used only once across login and account actions, including enrollment confirmation; wait for the next code before another action
- The secret is stored per-user in the database; enrollment happens in-browser without any email or out-of-band step

**Email OTP**

- A one-time code is generated and emailed to the user on each login
- Requires SMTP settings (`smtp_host`, `smtp_port`, `smtp_username`, `smtp_password`, `smtp_from`) to be configured
- No enrollment step — the code is sent immediately

---

## Trusted Devices

When `trust_device_enabled` is `true`, the MFA page shows a "Trust this device" checkbox. If checked, a cryptographic token is stored in a long-lived cookie on the user's browser. On subsequent logins from the same device, MFA is skipped for the duration of `trust_device_expiration`.

Trusted device tokens are stored in the `trusted_devices` table and cleaned up automatically by the background cleanup process.

---

## Admin UI

The Admin UI is a React application (built with yarcl) embedded into the Go binary via `go:embed`. It is served at `/admin/` and authenticates through Auténtico itself using the auto-seeded `autentico-admin` OIDC client.

### Pages

**Dashboard**

- Live stats: total users, active clients, active sessions, recent logins (last 24h)
- Quick action buttons: Create User, Create Client

**Users**

- Full user list with username, email, role, status (active, locked, failed attempts), and creation date
- Create users with role selection
- Edit user details and role
- Deactivate users (soft delete)
- Unlock accounts that have been locked by the account lockout policy

**Clients**

- Full client list with name, client ID, type (confidential/public), grant types, and status
- Create clients with all registration options (redirect URIs, grant types, response types, scopes, auth method, client type)
- Edit client configuration
- View client details (including redirect URIs, grant types, and creation metadata)
- Deactivate and reactivate clients, or permanently delete an inactive client after confirming its ID

**Sessions**

- Session list with ID, user, IP address, user agent, creation time, expiry, and status (active/expired/deactivated)
- Filter by user ID or status
- Deactivate individual sessions (forces logout)
- View full session details

### Settings API

The Admin UI communicates with the server over a dedicated admin API. Settings can also be managed directly via HTTP:

```bash
# Read all current settings (sensitive keys omitted)
curl -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:9999/admin/api/settings

# Update settings (hot-reloaded immediately, no restart needed)
curl -X PUT \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"require_mfa": "true", "mfa_method": "totp"}' \
  http://localhost:9999/admin/api/settings
```

### Building the Admin UI

The Admin UI build output is copied to `pkg/admin/dist/` (git-ignored) and embedded at compile time. Build it before compiling the binary, and again after changing the frontend source:

```bash
# Build the Admin UI and copy it into the embed directory
make admin-ui-build

# Or build everything (Admin UI + Go binary) in one step
make build
```

### Admin UI Development Mode

```bash
# Terminal 1: start the Go server
make run

# Terminal 2: start the Vite dev server (hot-reload)
cd admin-ui && pnpm dev
```

The dev server runs at `http://localhost:5173/admin/` and proxies API requests to the Go server on port 9999.

---

## Account UI

The Account UI is a React SPA (built with React 19, React Router v7, TanStack Query, and Tailwind CSS) embedded into the Go binary via `go:embed`. It is served at `/account/` and lets authenticated users manage their own profile and security settings without involving an administrator.

Authentication is handled automatically: on first visit, users are redirected through the standard OIDC Authorization Code flow using the auto-seeded `autentico-account` public client, then returned to `/account/callback` to complete token exchange.

### Pages

**Dashboard**

- Security status summary — shows whether TOTP is configured and displays the user's username and email
- Quick link to the Security page for configuration

**Profile**

- Edit personal information; visible fields are controlled by backend settings:
  - Username (if `allow_username_change` is enabled)
  - Email (if `allow_email_change` is enabled)
  - First name, last name, phone number, profile picture URL, locale
  - Street address, city, state/region, postal code, country

**Security**

- **Password**: Change password with current password verification
- **TOTP (Two-Factor Authentication)**: Set up TOTP by scanning a QR code in any authenticator app (Google Authenticator, Authy, 1Password, etc.) and confirming with a 6-digit code; disable TOTP with a fresh 6-digit authenticator code and current password (if set)
- **Passkeys**: Register new passkeys via WebAuthn ceremony, view existing passkeys with creation date, rename or remove any passkey

**Sessions (Devices)**

- Account UI lists one row per browser/device (IdP session), not per OAuth session — matches the user's mental model of "I'm signed in here"
- Each row shows IP, user agent, last activity, creation time, and the number of apps currently signed in via SSO on that device
- Current device is marked with a badge
- Revoking a device cascade-kills every OAuth session born from it plus their access/refresh tokens — a single button truly logs the user out of every app on that device
- `/oauth2/logout` signs out the current browser by default. To end all of a user’s sessions, enable **Sign out on all devices at logout** in **Settings → Sessions & Tokens**. Without an ID token matching the current browser login, the user must confirm. Apps registered for back-channel logout receive best-effort notifications.

**Trusted Devices**

- List devices that currently bypass MFA prompts, with device name, last used date, and expiration
- Revoke any trusted device to require MFA on its next login

**Connected Providers**

- List external identity providers (e.g., federated SSO) linked to the account, with provider name, associated email, and connection date
- Disconnect a provider; lockout prevention blocks disconnection if it is the user's only login method and they have no password

### Building the Account UI

The Account UI build output is copied to `pkg/account/dist/` (git-ignored) and embedded at compile time. Build it before compiling the binary, and again after changing the frontend source:

```bash
# Build Account UI and copy assets into the embed directory
make account-ui-build

# Or build everything (Admin UI + Account UI + Go binary) in one step
make build
```

### Account UI Development Mode

```bash
# Terminal 1: start the Go server
make run

# Terminal 2: start the Vite dev server (hot-reload)
cd account-ui && pnpm dev
```

The dev server proxies API requests to the Go server on port 9999.

---

## Endpoints

### OIDC Discovery & Identity

| Endpoint                                   | Method   | Description                                   |
| ------------------------------------------ | -------- | --------------------------------------------- |
| `/.well-known/openid-configuration`        | GET      | OIDC discovery document                       |
| `/oauth2/.well-known/jwks.json`            | GET      | JWK Set — public keys for token verification  |
| `/oauth2/certs`                            | GET      | Alias for JWKS (legacy path)                  |
| `/oauth2/authorize`                        | GET      | Authorization endpoint — renders login page   |
| `/oauth2/token`                            | POST     | Token endpoint — code exchange, refresh, ROPC |
| `/oauth2/protocol/openid-connect/token`    | POST     | Keycloak-compatible token path                |
| `/oauth2/userinfo`                         | GET/POST | UserInfo endpoint                             |
| `/oauth2/protocol/openid-connect/userinfo` | GET/POST | Keycloak-compatible userinfo path             |
| `/oauth2/introspect`                       | POST     | Token introspection (RFC 7662)                |
| `/oauth2/revoke`                           | POST     | Token revocation (RFC 7009)                   |
| `/oauth2/logout`                           | GET, POST | Sign out this browser or all devices          |

### Authentication Flows

| Endpoint                          | Method   | Description                                         |
| --------------------------------- | -------- | --------------------------------------------------- |
| `/oauth2/login`                   | POST     | Username/password form submission                   |
| `/oauth2/mfa`                     | GET/POST | MFA challenge render and verification               |
| `/oauth2/signup`                  | GET/POST | Self-service user registration (when enabled)       |
| `/onboard`                        | GET/POST | First-run admin onboarding (disabled after first user) |
| `/oauth2/passkey/login/begin`     | GET      | Begin WebAuthn authentication/registration ceremony |
| `/oauth2/passkey/login/finish`    | POST     | Complete WebAuthn authentication ceremony           |
| `/oauth2/passkey/register/finish` | POST     | Complete WebAuthn registration ceremony             |

### Client Registration (Admin Only)

| Endpoint                       | Method | Description                     |
| ------------------------------ | ------ | ------------------------------- |
| `/oauth2/register`             | POST   | Register a new OAuth2 client    |
| `/oauth2/register`             | GET    | List all registered clients     |
| `/oauth2/register/{client_id}` | GET    | Get a specific client           |
| `/oauth2/register/{client_id}` | PUT    | Update a client's configuration |
| `/oauth2/register/{client_id}` | DELETE | Permanently delete a client     |

### Admin API

A live user access token must include `autentico-admin` in its audience. Administrators have full access. The [`directory` role](https://getautentico.dev/users/overview/#roles) can read all active user profiles, email addresses, groups and memberships through six GET endpoints. Assign it only to trusted accounts. All writes, custom claims, security state and the Admin UI remain admin-only.

| Endpoint                  | Method              | Description                  |
| ------------------------- | ------------------- | ---------------------------- |
| `/admin/api/users`        | GET/POST            | List or create users         |
| `/admin/api/users/{id}`   | GET/PUT/DELETE      | Read, update or delete a user |
| `/admin/api/users/{id}/groups` | GET             | List a user's groups         |
| `/admin/api/groups`       | GET/POST            | List or create groups        |
| `/admin/api/groups/{id}`  | GET/PUT/DELETE      | Read, update or delete a group |
| `/admin/api/groups/{id}/members` | GET/POST     | List or add group members    |
| `/admin/api/users/{id}/unlock` | POST                | Unlock a locked user account |
| `/admin/api/clients`      | GET/POST/PUT/DELETE | Client management            |
| `/admin/api/sessions`     | GET/DELETE          | Session management           |
| `/admin/api/stats`        | GET                 | Dashboard statistics         |
| `/admin/api/settings`     | GET/PUT             | Read/update runtime settings |

### User Self-Service

| Endpoint | Method | Description                                 |
| -------- | ------ | ------------------------------------------- |
| `/user`  | POST   | Create a user (for API-driven provisioning) |

### Account Self-Service API (Bearer Token Required)

| Endpoint                                | Method       | Description                                    |
| --------------------------------------- | ------------ | ---------------------------------------------- |
| `/account/api/settings`                 | GET          | UI configuration (auth mode, field visibility) |
| `/account/api/profile`                  | GET / PUT    | Get or update user profile                     |
| `/account/api/password`                 | POST         | Change password                                |
| `/account/api/sessions`                 | GET          | List active OAuth sessions                     |
| `/account/api/sessions/{id}`            | DELETE       | Revoke a session                               |
| `/account/api/passkeys`                 | GET          | List registered passkeys                       |
| `/account/api/passkeys/register/begin`  | POST         | Begin WebAuthn registration ceremony           |
| `/account/api/passkeys/register/finish` | POST         | Complete WebAuthn registration ceremony        |
| `/account/api/passkeys/{id}`            | PATCH/DELETE | Rename or remove a passkey                     |
| `/account/api/mfa`                      | GET          | Get MFA status                                 |
| `/account/api/mfa/totp/setup`           | POST         | Initialize TOTP enrollment (returns QR code)   |
| `/account/api/mfa/totp/verify`          | POST         | Confirm TOTP enrollment with a 6-digit code    |
| `/account/api/mfa/totp`                 | DELETE       | Disable TOTP                                   |
| `/account/api/trusted-devices`          | GET          | List trusted devices                           |
| `/account/api/trusted-devices/{id}`     | DELETE       | Revoke a trusted device                        |
| `/account/api/connected-providers`      | GET          | List connected external providers              |
| `/account/api/connected-providers/{id}` | DELETE       | Disconnect an external provider                |

---

## Supported Grant Types

| Grant Type                    | Use Case                                                        |
| ----------------------------- | --------------------------------------------------------------- |
| `authorization_code` (+ PKCE) | Web apps, SPAs, native apps. The recommended default.           |
| `refresh_token`               | Obtaining new access tokens without re-authenticating the user. |
| `password` (ROPC)             | Legacy clients and trusted internal tooling. Use with caution.  |

---

## Client Interaction Examples

### Register an OAuth2 Client (Admin Only)

```bash
# Obtain an admin access token
ADMIN_TOKEN=$(curl -s -X POST http://localhost:9999/oauth2/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password&username=admin@example.com&password=AdminPassword123!" \
  | jq -r '.access_token')

# Register a confidential client
curl -X POST http://localhost:9999/oauth2/register \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "My Application",
    "redirect_uris": ["https://myapp.com/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "client_type": "confidential",
    "token_endpoint_auth_method": "client_secret_basic"
  }'
```

The `client_secret` in the response is shown once. Store it securely — it is hashed in the database with bcrypt or opt-in Argon2id and cannot be retrieved.

### Register a Public Client (SPA/Mobile)

```bash
curl -X POST http://localhost:9999/oauth2/register \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "client_name": "My SPA",
    "redirect_uris": ["http://localhost:3000/callback"],
    "grant_types": ["authorization_code"],
    "client_type": "public",
    "token_endpoint_auth_method": "none"
  }'
```

### Authorization Code Flow (with PKCE)

```javascript
// Generate PKCE parameters
function generateCodeVerifier() {
  const array = new Uint8Array(32);
  crypto.getRandomValues(array);
  return btoa(String.fromCharCode(...array))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function generateCodeChallenge(verifier) {
  const data = new TextEncoder().encode(verifier);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return btoa(String.fromCharCode(...new Uint8Array(digest)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

const codeVerifier = generateCodeVerifier();
sessionStorage.setItem("code_verifier", codeVerifier);

const params = new URLSearchParams({
  response_type: "code",
  client_id: "your_client_id",
  redirect_uri: "https://myapp.com/callback",
  scope: "openid profile email",
  state: crypto.randomUUID(),
  nonce: crypto.randomUUID(),
  code_challenge: await generateCodeChallenge(codeVerifier),
  code_challenge_method: "S256",
});

window.location.href = `http://localhost:9999/oauth2/authorize?${params}`;
```

### Token Exchange

```bash
# Confidential client (client_secret_basic — recommended)
curl -X POST http://localhost:9999/oauth2/token \
  -u "your_client_id:your_client_secret" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&code=YOUR_CODE&redirect_uri=https://myapp.com/callback"

# Public client (PKCE)
curl -X POST http://localhost:9999/oauth2/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=authorization_code&client_id=your_client_id&code=YOUR_CODE&redirect_uri=https://myapp.com/callback&code_verifier=YOUR_CODE_VERIFIER"
```

A successful response contains `access_token`, `id_token`, `refresh_token`, `token_type`, and `expires_in`.

---

## Security Considerations

As an identity provider, Auténtico is a critical trust boundary. The following considerations apply in production:

- **TLS** — always deploy behind a reverse proxy with TLS. Tokens must never travel over plaintext. Set all `*_SECURE` bootstrap flags to `true`.
- **Secrets** — the `.env` secrets (`AUTENTICO_PRIVATE_KEY`, `*_SECRET`, `*_KEY`) must be generated fresh per deployment and stored with appropriate access controls (environment injection, secrets manager).
- **CSRF** — `gorilla/csrf` protects all browser-facing form endpoints. The CSRF secret must be stable across restarts (so set `AUTENTICO_CSRF_SECRET_KEY` explicitly in production rather than regenerating it).
- **Redirect URI validation** — exact registered URIs use byte-for-byte matching. A compatibility wildcard can match one plain path segment for test callbacks; host, surrounding path and query remain fixed.
- **Client secrets** — stored as bcrypt hashes by default, or Argon2id when opted in with `AUTENTICO_CREDENTIAL_HASH_ALG=argon2id`. The plaintext is only available at registration time.
- **Verification resend privacy** — accepted resend requests use one generic response and delay policy; SMTP delivery runs in the background with bounded concurrency and operation timeouts.
- **Opaque redirect state** — authorization and logout callbacks URL-encode state and preserve existing callback query parameters.
- **Token introspection** — confidential clients authenticate to inspect their own tokens; admin bearer callers need the admin API audience and current admin role. Access and refresh tokens are checked against their own expiry, and `exp` reports the submitted token's lifetime. `aud` reports the submitted JWT's audiences as an array; `jti` reports its JWT identifier. Missing optional claims are omitted.
- **Magic-link limits**: One email per account per minute. Resends share five incorrect-code attempts and the original expiry across clients; exhausted windows stay blocked until expiry.
- **Administrator access**: The last active admin cannot be demoted, deactivated or deleted, including through self-service or approved deletion. Create or promote another active admin first.
- **Account deletion**: Immediate deletion requires current-password confirmation, rechecks live credentials and the caller session in its transaction, and records an audit event. Passwordless accounts use admin review.
- **Password hashing** — bcrypt by default; opt into Argon2id for new user passwords and client secrets with `AUTENTICO_CREDENTIAL_HASH_ALG=argon2id` and restart. Both stored formats remain verifiable, without login rehashing. See [credential hashing](https://getautentico.dev/authentication/password/#credential-hashing) for costs and downgrade compatibility.
- **Account lockout** — configure `account_lockout_max_attempts` and `account_lockout_duration` to limit single-account brute-force exposure. Password attempts share an atomic account-level budget across login and confirmation.
- **Consistent browser MFA and consent** — password, signup, email verification, magic links, passkeys and federation share current-client MFA and consent checks. Passkeys and upstream logins do not replace configured local MFA. Routine schema 18 preserves sessions and records completed MFA evidence for SSO; older sessions need fresh authentication when MFA is required.
- **Bound consent and authentication time** — consent requires a short-lived continuation bound to the browser and original request, and rechecks current client, MFA and session freshness on display and approval. Signed `prompt`/`max_age` controls survive all browser login paths; token rotation preserves original `auth_time`.
- **Rate limiting** — built-in two-tier per-IP rate limiter on `/oauth2/signup` (POST, including `/signup/`), `/oauth2/login`, `/oauth2/mfa`, `/oauth2/token`, `/oauth2/passkey/login/finish`, and `POST /account/api/deletion-request`. A per-second limit (default 5 rps / burst 10) stops rapid bursts; a per-minute limit (default 20 rpm / burst 20) caps sustained enumeration. Set `AUTENTICO_RATE_LIMIT_RPS=0` to disable both.
- **Federation network protection**: Discovery, token and signing-key requests reject private and metadata addresses at connection time, including redirects and DNS changes. Providers need public endpoints.
- **Trusted proxy IPs** — forwarding headers are ignored unless the connecting peer matches `AUTENTICO_TRUSTED_PROXIES`. Trusted chains are read from right to left for rate limits, audit logs and session IPs. After upgrading a proxied deployment, configure the proxy CIDRs to retain per-client limits; otherwise clients share the proxy IP and budget.
- **Anti-timing delay** — auth endpoints add a random delay (default 50–150 ms) to prevent user enumeration via response timing. Unknown usernames perform a dummy verification using the selected credential hash algorithm. Mixed stored algorithms and costs can have different verification latencies. Configurable via `AUTENTICO_ANTI_TIMING_MIN_MS` / `AUTENTICO_ANTI_TIMING_MAX_MS`; set both to `0` to disable (e.g. for profiling).
- **JWT signing** — the private key never leaves the server. Relying parties verify tokens using the public JWKS.
- **ROPC scope** — restrict the password grant to only clients that genuinely need it by omitting `"password"` from other clients' `grant_types`.

---

## Deployment & Operations

### Single Binary (Simplest)

```bash
./autentico init --url https://auth.example.com
./autentico onboard --username admin --password "$ADMIN_PASSWORD"
./autentico start
```

Place an nginx or Caddy instance in front for TLS. The `onboard` step is optional if you prefer to use the browser wizard at `/onboard` after starting.

### Docker

The included `Dockerfile` produces a slim Debian image that runs `autentico start` on port 9999 with `/app/data` as its working directory and volume. It does not terminate TLS; put a reverse proxy in front of it in production.

```bash
docker build -t autentico .
docker run -p 127.0.0.1:9999:9999 \
  -e AUTENTICO_APP_URL=https://auth.example.com \
  -e AUTENTICO_LISTEN_PORT=9999 \
  -e AUTENTICO_PRIVATE_KEY="..." \
  -e AUTENTICO_ACCESS_TOKEN_SECRET="..." \
  -e AUTENTICO_REFRESH_TOKEN_SECRET="..." \
  -e AUTENTICO_CSRF_SECRET_KEY="..." \
  -e AUTENTICO_TOTP_ENCRYPTION_KEY="..." \
  -v /data:/app/data \
  autentico
```

### Docker Compose

```bash
docker compose up -d
```

The provided `docker-compose.yml` builds the image, maps port 9999 on `127.0.0.1` only and runs `start --auto-setup`, which generates a `.env` with fresh secrets on the data volume on first start and reuses it afterwards. Open `http://localhost:9999/onboard` to create the admin account.

### Kubernetes (Helm)

A Helm chart is included in [`deploy/helm/autentico`](deploy/helm/autentico). Release builds package it as a `.tgz` archive, attach it to the GitHub release, and publish it to GitHub Container Registry as an OCI artifact.

Install the published chart:

```bash
helm install autentico oci://ghcr.io/eugenioenko/charts/autentico \
  --version <chart-version> \
  --namespace autentico \
  --create-namespace \
  --set application.appUrl=https://auth.example.com
```

Or install directly from the repository:

```bash
helm install autentico ./deploy/helm/autentico \
  --namespace autentico \
  --create-namespace \
  --set application.appUrl=https://auth.example.com
```

The chart creates a `PersistentVolumeClaim` for the SQLite database and keeps a single replica, because SQLite is a single-writer database. Set `persistence.createPV=true` only in clusters without a dynamic storage provisioner. For production, disable `application.launchWithAutoSetup` and provide the bootstrap secrets through `envFrom`:

```bash
kubectl create secret generic autentico-secrets -n autentico \
  --from-literal=AUTENTICO_ACCESS_TOKEN_SECRET='...' \
  --from-literal=AUTENTICO_REFRESH_TOKEN_SECRET='...' \
  --from-literal=AUTENTICO_CSRF_SECRET_KEY='...' \
  --from-literal=AUTENTICO_PRIVATE_KEY='...' \
  --from-literal=AUTENTICO_TOTP_ENCRYPTION_KEY='...'

helm upgrade --install autentico ./deploy/helm/autentico \
  --namespace autentico \
  --set application.appUrl=https://auth.example.com \
  --set application.launchWithAutoSetup=false \
  --set envFrom[0].secretRef.name=autentico-secrets
```

See the [chart README](deploy/helm/autentico/README.md) for persistence options, backups, migrations, and all supported values. After installation, run `helm test autentico -n autentico` to check the `/healthz` endpoint.

To build the chart archive locally:

```bash
make helm-lint
make helm-package
# -> dist/helm/autentico-<version>.tgz
```

`make helm-push` publishes the archive to `HELM_CHART_REPO`. By default the owner is derived from the `origin` remote, so a fork publishes to `oci://ghcr.io/<fork-owner>/charts`; override the variable to publish elsewhere. Run `helm registry login ghcr.io` first.

Release workflows use the repository that runs them, not the upstream repository. Pushing a tag such as `v0.1.0-test.1` to a fork publishes the chart to that fork's GHCR namespace (`oci://ghcr.io/<fork-owner>/charts/autentico`) and the Docker image to `ghcr.io/<fork-owner>/autentico`, without touching the upstream registry. Make the GHCR package public or run `helm registry login ghcr.io` to install it.

### Reverse Proxy (nginx example)

```nginx
upstream autentico {
    server 127.0.0.1:9999;
    keepalive 32;
}

server {
    listen 443 ssl http2;
    server_name auth.example.com;

    ssl_certificate /etc/ssl/certs/auth.example.com.crt;
    ssl_certificate_key /etc/ssl/private/auth.example.com.key;

    location / {
        proxy_pass http://autentico;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

For nginx on the same host, set `AUTENTICO_TRUSTED_PROXIES=127.0.0.1/32,::1/128` in Autentico and restart it. For Docker, trust the proxy address or dedicated proxy network as seen by Autentico. Trust only proxy CIDRs; forwarded headers from other peers are ignored.

### Backup

```bash
# Hot backup (safe while the server is running)
sqlite3 /data/autentico.db ".backup /backup/autentico-$(date +%Y%m%d-%H%M%S).db"
```

The database is a single file. Back it up like any other file. SQLite's WAL mode (the default) allows consistent hot backups.

### Database Migrations

Autentico uses explicit, versioned schema migrations. The binary will refuse to start if the database schema is behind:

```
database is at version 1, this binary requires version 2 — run: autentico migrate
```

To apply pending migrations:

```bash
autentico migrate
```

The command shows the current and target schema versions and asks you to type the target number to confirm. Routine migrations run automatically at startup; major migrations require an explicit migration command and create a protected backup automatically, restoring it if migration fails.

**Upgrading to v3 (schemas 15 and 17):** schema 15 invalidates all existing tokens and OAuth/SSO sessions; schema 17 encrypts existing TOTP enrollments without resetting them. Stop the application and prepare a persistent `AUTENTICO_TOTP_ENCRYPTION_KEY` first (run `autentico init` on an existing `.env`, or supply the key through the environment). Run `autentico migrate`, read the warnings, and type the target schema shown (`19`). For unattended deployments, use `autentico migrate --approve-major=15,17` (or `--approve-major=17` from schema 15 or 16). These are database schema numbers, not release numbers. Restart only after migration succeeds, and keep the encryption key for future restarts and restores. Docker users should run migration as a one-off container against the existing database volume. See the [v3 migration guide](https://getautentico.dev/deployment/migrations/#upgrading-to-v3-schemas-15-and-17) for key setup, Docker Compose commands, backup behavior, and recovery.

Routine migrations are applied automatically on startup by default. A pending major migration stops startup before any migrations are applied. To disable automatic routine migrations too, use `--no-auto-migrate`:

```bash
autentico start --no-auto-migrate
```

### Health Check

`GET /healthz` returns `200` when the server and database are healthy and `503` when the database is unreachable. Use it for liveness and readiness probes.

### Go Runtime Tuning

```bash
# In containerized environments, set GOMAXPROCS explicitly
# Go may not correctly detect container CPU quotas
GOMAXPROCS=4 ./autentico start

# Reduce GC pressure at the cost of higher memory usage
GOGC=200 ./autentico start
```

SQLite write serialization is the primary throughput bottleneck, not CPU parallelism. GOMAXPROCS primarily benefits concurrent request handling and cryptographic operations.

### Migration Path

When SQLite write throughput becomes a constraint (typically > 100k daily active users with high concurrent write peaks), the `pkg/db` abstraction allows a backend swap. A typical migration path is dual-write (SQLite as source of truth → PostgreSQL as replica) followed by a read cutover and finalization.

---

## ForwardAuth

Protect applications behind Caddy, nginx or Traefik using a separate, host-scoped browser session linked to the central login. Register applications in **Admin → Protected Apps**, restrict trusted proxy peers and return paths, and configure the proxy to check each request. Existing authentication methods, MFA, SSO and central revocation apply. Applications may share a site with Autentico or use unrelated domains; explicitly register each exact HTTPS origin. Cross-domain login uses browser-bound, single-use authorization codes and separate host-scoped cookies, including with third-party cookies blocked.

See the [ForwardAuth integration guide](https://getautentico.dev/integrate/forward-auth/) for the proxy contract, complete tested configurations, cookie handling and the Docker/Chromium black-box suite (`python3 tests/proxy/run.py --binary "$PWD/autentico"`).

## Testing

Auténtico treats authentication as a correctness-critical system, not just an application layer. Testing is validated at four levels: automated tests, RFC compliance review, OIDC conformance testing, and load testing.

### Testing Philosophy

Testing is designed around three principles:

- **Spec alignment over implementation convenience** — behavior is derived from RFC and OIDC specifications, not inferred
- **Full-flow validation** — tests exercise complete authentication lifecycles, not isolated functions
- **Failure-driven coverage** — edge cases and negative paths are explicitly tested (invalid tokens, expired codes, replay attempts, malformed requests)

The goal is not just high coverage, but **high confidence that every externally observable behavior matches the protocol specification**.

### Automated Tests

**1,800+ tests** across unit, integration, end-to-end, security, functional, and browser tests at **70.4% coverage**.

- **Unit and integration tests** — validate deterministic logic (token generation, validation rules, claim construction) and cross-package invariants (authorization code lifecycle, session ↔ token relationships, client authentication rules)
- **End-to-end tests** — execute full OAuth2/OIDC flows over HTTP against a real server instance, including redirects, cookies, token exchange, revocation, introspection, and logout
- **Security tests** — negative-path test suite derived from public OAuth/OIDC CVEs (Keycloak, Auth0, Okta), RFC 6819 (OAuth Threat Model), and RFC 9700. Covers redirect URI manipulation, auth code replay/reuse, PKCE downgrade, JWT algorithm confusion, refresh token rotation abuse, cross-client token isolation, IDOR on account endpoints, session fixation, SSRF via federation, role escalation, and information disclosure. Each test targets a specific, documented attack pattern — not synthetic fuzzing
- **Functional tests** — black-box HTTP tests (TypeScript/Vitest) against a running server, covering auth flows, parameter tampering rejection, and token lifecycle
- **Browser tests** — Playwright tests that drive a real browser through authentication flows, verifying the full user-facing experience

Critical invariants (e.g., "authorization code can only be used once", "refresh token rotation invalidates previous token") are tested explicitly across layers.

```bash
make test                                        # Run all Go tests (unit + integration + e2e)
go test ./pkg/token/... -v                       # Run a specific package
go test -run TestCreateUser ./pkg/user/... -v    # Run a single test
go test ./tests/e2e/... -v                       # Run end-to-end tests only
cd tests/functional && npx vitest run            # Run functional tests
cd tests/browser && npx playwright test          # Run browser tests
```

Tests run with `-p 1` (sequential) because they share a process-level SQLite handle. Unit tests use an in-memory database, making them fast and isolated.

### RFC Compliance Review

Unlike typical implementations that rely on partial compliance or framework defaults, Auténtico performs a **systematic, spec-driven audit** of every protocol feature.

Each RFC is treated as a source of truth:
- Every **MUST** requirement is implemented and verified
- **SHOULD/MAY** clauses are evaluated and explicitly accepted or rejected
- All decisions are documented and tested

The review is structured as a 10-phase audit. Each phase reads the spec, verifies every MUST/SHOULD/MAY requirement against the implementation, annotates the code with inline RFC section references, adds both positive and negative tests, and checks the Security Considerations section.

| Phase | Spec | Status |
|---|---|---|
| 1 | RFC 6749 — OAuth 2.0 Core | ✅ Done |
| 2 | RFC 6750 — Bearer Token Usage | ✅ Done |
| 3 | RFC 7636 — PKCE | ✅ Done |
| 4 | RFC 7009 — Token Revocation | ✅ Done |
| 5 | RFC 7662 — Token Introspection | ✅ Done |
| 6 | OIDC Core 1.0 | ✅ Done |
| 7 | OIDC Discovery 1.0 | ✅ Done |
| 8 | OIDC RP-Initiated Logout 1.0 | ✅ Done |
| 9 | RFC 7591 — Dynamic Client Registration | ✅ Done |
| 10 | RFC 8414 — Authorization Server Metadata | ✅ Done |
| 14 | OIDC Back-Channel Logout 1.0 | ✅ Done |

This process effectively turns the RFCs into an executable specification enforced by tests.

The review found and fixed **11 protocol-level bugs**, including:

- Incorrect edge-case handling in token validation
- Missing negative-path checks (e.g., malformed or replayed inputs)
- Subtle spec violations that would not surface in normal testing

These were identified *by reading the RFCs line-by-line*, not by observing runtime failures — a class of issues that typical test suites miss. See [`rfc/rfc.md`](rfc/rfc.md) for the full bug inventory, MUST/SHOULD/MAY compliance tables, and per-phase test lists. All protocol-facing code now carries inline comments referencing the exact spec section that mandates the behavior.

### OIDC Conformance Testing

Auténtico passes the [OpenID Foundation `oidcc-basic-certification-test-plan`](https://openid.net/certification/) — the official conformance test suite for Basic OpenID Providers. The suite covers the full Authorization Code flow: discovery, authorization, token exchange, token refresh, ID token validation, UserInfo, and session management.

Passing this suite validates interoperability with real-world OIDC clients and confirms that Auténtico behaves as a standards-compliant OpenID Provider under strict test conditions. These are the same tests used in the official OIDC certification process.

```bash
# Start Auténtico with conformance-compatible settings (HTTP, no rate limiting)
make conformance-server

# Pull and start the conformance suite at https://localhost:8443
make conformance-suite
```

### Load Testing

Stress tests using [k6](https://k6.io) exercise the full PKCE auth code flow (authorize → login → token exchange → introspect → refresh). See the [performance benchmarks](#on-sqlite-as-the-database) for results and [`stress/README.md`](stress/README.md) for the full methodology, test profiles, and how to reproduce.

### Reproducibility

All testing layers are reproducible locally:

- Automated tests: `make test`
- RFC audit artifacts: see [`rfc/rfc.md`](rfc/rfc.md)
- OIDC conformance suite: `make conformance-suite`
- Load testing: see [`stress/README.md`](stress/README.md)

No internal or proprietary tooling is required — the entire validation pipeline is transparent and executable by anyone.

---

## Use as a Test Fixture

Autentico's single-binary architecture makes it practical to spin up a fresh, fully functional OIDC server per test — no Docker containers, no mocks, no shared state between tests.

**Why this matters:** most IdP test setups either use mock servers (which don't test real OAuth flows) or Docker containers (which take 10–30 seconds to start). Autentico starts in ~375ms including database initialization, admin account creation, client registration, and CORS configuration. This makes fresh-server-per-test viable even in large test suites.

**Setup pattern:**

1. **Global setup** (once) — download the binary and run `autentico init` to generate a `.env`:

```bash
curl -fsSL -o autentico https://github.com/eugenioenko/autentico/releases/latest/download/autentico-linux-amd64
chmod +x autentico
./autentico init --url http://localhost:9999
```

2. **Per-test fixture** — for each test, wipe the database, onboard, start, seed, run, and tear down:

```bash
# Clean previous state
rm -f autentico.db autentico.db-shm autentico.db-wal

# Create admin account headlessly
./autentico onboard --username admin --password "Admin123!" --email admin@test.com

# Start with rate limiting and anti-timing delays disabled for test speed
AUTENTICO_RATE_LIMIT_RPS=0 \
AUTENTICO_RATE_LIMIT_RPM=0 \
AUTENTICO_ANTI_TIMING_MIN_MS=0 \
AUTENTICO_ANTI_TIMING_MAX_MS=0 \
./autentico start &

# Wait for ready, then seed test data via admin API
# ... create clients, users, configure CORS ...
```

3. **After the test** — send `SIGTERM` to the process.

The full per-test lifecycle (clean DB → onboard → start → seed → run test → shutdown) completes in under 400ms of server overhead. Running 15 browser-based E2E tests takes ~18 seconds; running the same suite 100 times (1,500 full server lifecycles) confirms zero flakiness from the IdP layer.

For a complete working example using Playwright, see the [test fixture guide](https://getautentico.dev/integrate/test-fixture/) in the documentation.

---

## API Documentation

**Interactive Swagger UI:**

```bash
make docs
# Opens at http://localhost:8888/swagger/index.html
```

**Static HTML reference:**

The pre-generated HTML API reference is available at [`/docs/index.html`](docs/index.html) in the repository, and hosted at [GitHub Pages](https://eugenioenko.github.io/autentico/index.html).

---

## Contributing

Contributions are welcome. Before starting significant work, open an issue to align on approach.

1. Fork the repository and create a feature branch
2. Make your changes; follow existing Go conventions and package structure
3. Add or update tests — `make test` must pass
4. Submit a pull request with a clear description of the change and its motivation

## Acknowledgments

- [@jentfoo](https://github.com/jentfoo) — security research and vulnerability reporting

---

## License

GNU GENERAL PUBLIC LICENSE. See [`LICENSE`](LICENSE) for the full text.


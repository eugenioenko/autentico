# Read-only LDAP profile

## 1. Bootstrap and transport

The optional server shares the Autentico process and SQLite database. All
LDAP settings come from bootstrap configuration. An existing OS environment
variable wins over the .env file, including an explicit empty address or false.
There is no database fallback in this phase. If runtime defaults are added
later, apply them only when the corresponding environment variable is absent.
The TLS private key must always remain environment-only.

Both listeners require the same matching PEM chain and private key. Use a
dedicated TLS identity separate from JWT signing. Bind all configured ports
before serving. Fail startup on invalid settings or an unavailable port.
Shutdown stops acceptance and drains LDAP handlers before closing SQLite.

RFC 4511 §4.14 and RFC 4513 §3 apply. The explicit TLS port accepts a single
StartTLS request as its first message, with no controls or request value.
All fields must use definite BER lengths (RFC 4511 §5.1).
It rejects plaintext binds and searches and closes on upgrade failure.
LDAPS starts TLS immediately. Both require TLS 1.2 or later. The server
supports a limited LDAPv3 profile. It makes no general LDAP conformance claim.

## 2. Authorization

RFC 4513 §§4–5.1 apply. Every connection starts anonymous and every bind
clears prior search rights. Process queued requests in arrival order so a
search cannot overtake a rebind. Abandon bypasses the queue (RFC 4511
§§4.2.1, 4.11). Only the dedicated service DN can search. Anonymous
binds grant no rights. The service hash is a single-quoted bcrypt hash in
.env. A successful user bind verifies credentials only. It cannot create an
OAuth grant, browser session or directory search permission. Writes, password
changes, SASL, Samba attributes and SMB credentials are outside this profile.

Accept the exact username (including an equals sign) or its escaped uid DN.
A recognized service or user DN takes precedence over a literal username.
Settings saves and imports publish a complete policy only after all changes
commit together. Each user bind uses one snapshot for lockout, authentication
mode, MFA and email verification. The allowlist selects
groups by exact name. Renaming a group removes access under its old name.
Recreating the old name opts that new group in. Review the allowlist when
reusing group names. Verify active status, unchanged password, current username,
group membership, email verification policy and absence of required MFA or
enrolled TOTP inside the shared password accounting transaction. Passkey-only
mode disallows user binds. Changes apply to the next operation. Autentico
cannot invalidate sessions or cached results held by a downstream LDAP client.

Apply the authentication limiter to TLS binds using the TCP peer address.
Use a common invalid-credentials result for account failures. Audit outcomes
after authentication. Never log request bodies, supplied credentials, filters
or returned attributes. Keep the library's diagnostic logger disabled.

## 3. Directory and limits

RFC 4511 §4.5, RFC 4514 §2.4, RFC 2307 §2.2 and RFC 2798 §2.2 apply.
Only allowlisted groups and their active users are visible. The search
projection includes only public directory fields. No user password, token,
TOTP seed or custom claim enters the search query. Group membership can be
listed for accounts that cannot perform a password-only bind.

User uid and group cn values are case-sensitive in both DNs and filters.
Match attribute types and container DNs case-insensitively. Compare memberOf
assertions as DNs so equivalent escaping and spacing work (RFC 4517 §4.2.15).

Migration 28 assigns separate autoincrement user and group numbers, backfills
existing accounts and maintains mappings on creation and hard deletion.
The published number is 10000 plus the stored sequence. Renaming, disabling
or reactivating a record preserves its number. Hard deletion retires it.
Back up and restore the whole database, including sqlite_sequence. The
lowest numbered visible group supplies the user's primary gidNumber. Changing
memberships can therefore change a user's primary group.

Each search reads one bounded membership snapshot. The server limits responses
to 500 entries and searches to 10 seconds, honoring lower client limits.
The deadline includes writing the last response. Close the connection if
a blocked write exceeds it. Register each search before dispatching a later
Abandon. An abandoned search sends no final response (RFC 4511 §4.11).
At most 20000 joined rows may be projected. It reports an administrative limit
when the snapshot exceeds that cap. LDAP messages are limited to 64 KiB and
the cleartext upgrade to 4 KiB. No paging or referral support is advertised.
Unsupported filter operations evaluate to Undefined, including under NOT.
Unsupported critical controls are rejected.

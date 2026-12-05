# Credential hashing

## 1. Selection and compatibility

`AUTENTICO_CREDENTIAL_HASH_ALG` is immutable bootstrap configuration: `bcrypt`
(default, including generated env files) or `argon2id`. Unknown and explicitly
empty values fail bootstrap before the database is opened. It controls new user
passwords and confidential-client secrets. Signup, invitation redemption,
onboarding, admin/account password changes, and resets use the same helper.
Existing hashes are verified by their format regardless of this setting. Login
never rewrites a hash; this feature includes no migration or automatic rehash.
Disabling Argon2id affects future writes only. Older bcrypt-only binaries cannot
verify existing Argon2id credentials, so downgrade requires restoring a compatible
backup or changing those credentials with a compatible server first.

## 2. Hash format and cost

Use Go's `x/crypto` implementations. Bcrypt retains cost 10 and its existing
72-byte limit. Argon2id uses RFC 9106 version 19, 19 MiB memory (19456 KiB), two
passes, one lane, a random 16-byte salt, and a 32-byte tag. This is an OWASP
Password Storage Cheat Sheet minimum profile. Encode it in PHC form:
`$argon2id$v=19$m=19456,t=2,p=1$<raw-base64-salt>$<raw-base64-tag>`.

Only this Argon2id profile is accepted in this first release. Reject unknown
formats, versions, cost parameters, invalid encodings, and wrong salt/tag lengths
before allocating Argon2 memory. Compare derived tags in constant time. Bound
Argon2 work to four concurrent operations per process; each uses 19 MiB of working
memory. User password hashing and verification stay outside SQLite writer transactions.
Client registration retains its existing atomic credential/access writes.
Do not log plaintext credentials, hashes, or salts.

## 3. Authentication behavior

Preserve account lockout, stale-credential rechecks inside writer transactions,
password-reset atomicity, and passkey-only NULL passwords. Unknown usernames do
one dummy verification with the selected algorithm before returning the same
generic error. Mixed stored algorithms/costs can have different verification
latencies; retain the existing rate limits and response delays.

Hash selection does not change client authentication transport, secret generation,
JWT signing, token hashing, password policy, API response schemas, or discovery.

References:
- [RFC 9106 §§3.1, 4, 7.4](https://www.rfc-editor.org/rfc/rfc9106.html)
- [OWASP Password Storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)
- [OWASP Authentication Responses](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#authentication-responses)

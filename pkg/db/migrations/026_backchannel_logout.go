package migrations

// OIDC Back-Channel Logout 1.0 §2.2: per-client registration metadata.
const migration026 = `
ALTER TABLE clients ADD COLUMN backchannel_logout_uri TEXT NOT NULL DEFAULT '';
ALTER TABLE clients ADD COLUMN backchannel_logout_session_required INTEGER NOT NULL DEFAULT 0;
`

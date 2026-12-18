package migrations

// RFC 7592 §2.3: keep only the retired identifier. A request validated before
// deletion may still be waiting for SQLite's writer when deletion commits.
const migration027 = `
CREATE TABLE retired_client_ids (client_id TEXT PRIMARY KEY NOT NULL);

CREATE TRIGGER prevent_client_id_reuse BEFORE INSERT ON clients
WHEN EXISTS (SELECT 1 FROM retired_client_ids WHERE client_id = NEW.client_id)
BEGIN SELECT RAISE(ABORT, 'client ID has been retired'); END;

CREATE TRIGGER prevent_retired_client_tokens BEFORE INSERT ON tokens
WHEN EXISTS (SELECT 1 FROM retired_client_ids WHERE client_id = NEW.client_id)
BEGIN SELECT RAISE(ABORT, 'client ID has been retired'); END;

CREATE TRIGGER prevent_retired_client_codes BEFORE INSERT ON auth_codes
WHEN EXISTS (SELECT 1 FROM retired_client_ids WHERE client_id = NEW.client_id)
BEGIN SELECT RAISE(ABORT, 'client ID has been retired'); END;

CREATE TRIGGER prevent_retired_client_device_codes BEFORE INSERT ON device_codes
WHEN EXISTS (SELECT 1 FROM retired_client_ids WHERE client_id = NEW.client_id)
BEGIN SELECT RAISE(ABORT, 'client ID has been retired'); END;

CREATE TRIGGER prevent_retired_client_consents BEFORE INSERT ON user_consents
WHEN EXISTS (SELECT 1 FROM retired_client_ids WHERE client_id = NEW.client_id)
BEGIN SELECT RAISE(ABORT, 'client ID has been retired'); END;
`

package backchannel

import (
	"database/sql"
	"errors"
	"fmt"
)

// Back-Channel Logout 1.0 §2.3: the OP tracks which RPs are logged in. Each
// OAuth session row is joined to its token for the client that holds it.
// Refresh leaves the previous session row active but revokes its token, so
// revoked rows are skipped: they name a sid the RP has already replaced.
// Callers collect targets before revoking anything in the same transaction.
const targetSelect = `SELECT DISTINCT c.client_id, c.backchannel_logout_uri,
	c.backchannel_logout_session_required, COALESCE(s.user_id, ''), COALESCE(s.idp_session_id, ''), s.id
FROM sessions s
JOIN tokens t ON t.access_token_hash = s.access_token_hash
JOIN clients c ON c.client_id = t.client_id
WHERE s.deactivated_at IS NULL AND t.revoked_at IS NULL AND c.is_active = 1 AND c.backchannel_logout_uri <> ''`

type row struct {
	clientID, uri        string
	sessionRequired      bool
	userID, idpSessionID string
	sessionID            string
}

func queryRows(tx *sql.Tx, where string, args ...any) ([]row, error) {
	rows, err := tx.Query(targetSelect+where, args...)
	if err != nil {
		return nil, fmt.Errorf("backchannel: query targets: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.clientID, &r.uri, &r.sessionRequired, &r.userID, &r.idpSessionID, &r.sessionID); err != nil {
			return nil, fmt.Errorf("backchannel: scan target: %w", err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("backchannel: read targets: %w", err)
	}
	return out, nil
}

// ForIdpSessionTx lists the RPs to notify when one IdP session ends. Call it
// inside the revoking transaction, before the OAuth sessions are deactivated.
func ForIdpSessionTx(tx *sql.Tx, idpSessionID string) ([]Target, error) {
	rows, err := queryRows(tx, ` AND s.idp_session_id = ?`, idpSessionID)
	if err != nil {
		return nil, err
	}
	var out targetSet
	for _, r := range rows {
		// Back-Channel Logout 1.0 §2.4: identify the RP session by sid (and sub).
		out.add(Target{ClientID: r.clientID, URI: r.uri, Subject: r.userID, SessionID: SessionID(idpSessionID, r.clientID)})
	}
	return out.list, nil
}

// ForUserTx lists the RPs to notify when a user's sessions are revoked. With
// keepAccessTokenHash empty every session ends; otherwise that one session is
// kept and only sid-scoped logouts are sent, so the RP does not end the kept
// session too. Call it before the sessions are deactivated or deleted.
func ForUserTx(tx *sql.Tx, userID, keepAccessTokenHash string) ([]Target, error) {
	where := ` AND s.user_id = ?`
	args := []any{userID}
	if keepAccessTokenHash != "" {
		where += ` AND s.access_token_hash <> ?`
		args = append(args, keepAccessTokenHash)
	}
	rows, err := queryRows(tx, where, args...)
	if err != nil {
		return nil, err
	}
	keptClient, keptIdp, err := keptSession(tx, keepAccessTokenHash)
	if err != nil {
		return nil, err
	}
	var out targetSet
	for _, r := range rows {
		if keptIdp != "" && r.clientID == keptClient && r.idpSessionID == keptIdp {
			// Earlier rows of the kept login share its sid; notifying would end the kept session.
			continue
		}
		if keepAccessTokenHash == "" && !r.sessionRequired {
			// Back-Channel Logout 1.0 §2.4: without sid, all sessions of sub at the RP are logged out.
			out.add(Target{ClientID: r.clientID, URI: r.uri, Subject: userID})
			continue
		}
		// Back-Channel Logout 1.0 §2.4: use the sid the RP received in its ID Token.
		// Browser logins share a derived sid; other grants received the session row id.
		sid := r.sessionID
		if r.idpSessionID != "" {
			sid = SessionID(r.idpSessionID, r.clientID)
		}
		out.add(Target{ClientID: r.clientID, URI: r.uri, Subject: userID, SessionID: sid})
	}
	return out.list, nil
}

func keptSession(tx *sql.Tx, accessTokenHash string) (string, string, error) {
	if accessTokenHash == "" {
		return "", "", nil
	}
	var clientID, idpSessionID string
	err := tx.QueryRow(`SELECT t.client_id, COALESCE(s.idp_session_id, '') FROM sessions s
		JOIN tokens t ON t.access_token_hash = s.access_token_hash
		WHERE s.access_token_hash = ?`, accessTokenHash).Scan(&clientID, &idpSessionID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", nil
	}
	if err != nil {
		return "", "", fmt.Errorf("backchannel: read kept session: %w", err)
	}
	return clientID, idpSessionID, nil
}

type targetSet struct {
	seen map[Target]bool
	list []Target
}

func (s *targetSet) add(t Target) {
	if s.seen == nil {
		s.seen = map[Target]bool{}
	}
	if !s.seen[t] {
		s.seen[t] = true
		s.list = append(s.list, t)
	}
}

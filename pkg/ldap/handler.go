package ldap

import (
	"database/sql"
	"errors"
	"net"
	"strings"
	"sync"

	"github.com/eugenioenko/autentico/pkg/audit"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/credentialhash"
	"github.com/eugenioenko/autentico/pkg/user"
	dn "github.com/go-ldap/ldap/v3"
	msg "github.com/vjeantet/goldap/message"
	wire "github.com/vjeantet/ldapserver"
)

// RFC 4511 §4.2.1: serialize operations across any change of identity.
type session struct {
	*directory
	mu        sync.Mutex
	pending   chan struct{}
	canSearch bool
}

func (s *session) ServeLDAP(w wire.ResponseWriter, m *wire.Message) {
	// RFC 4511 §4.11: Abandon has no response and must not wait for the search.
	if id, ok := m.ProtocolOp().(msg.AbandonRequest); ok {
		if target, found := m.Client.GetMessageByID(int(id)); found {
			if _, search := target.ProtocolOp().(msg.SearchRequest); search {
				target.Abandon()
			}
		}
		return
	}
	// RFC 4511 §§4.2.1, 5.3: bound the work queued behind a slow bind or
	// search. Close an overloaded connection instead of dropping a rebind.
	select {
	case s.pending <- struct{}{}:
		defer func() { <-s.pending }()
	default:
		_ = m.Client.GetConn().Close()
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// RFC 4511 §4.1.11: no critical controls are supported by this profile.
	code := wire.LDAPResultUnwillingToPerform
	if controls := m.Controls(); controls != nil {
		for _, c := range *controls {
			if c.Criticality() {
				code = wire.LDAPResultUnavailableCriticalExtension
			}
		}
	}
	conn := m.Client.GetConn()
	ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	switch req := m.ProtocolOp().(type) {
	case msg.BindRequest:
		// RFC 4513 §4: even an unsuccessful rebind drops previous privileges.
		s.canSearch = false
		if code != wire.LDAPResultUnavailableCriticalExtension {
			code = s.bind(req, ip)
		}
		if code != wire.LDAPResultSuccess {
			audit.Log(audit.EventLoginFailed, nil, audit.TargetUser, "", audit.Detail("method", "ldap"), ip)
		}
		w.Write(wire.NewBindResponse(code))
	case msg.SearchRequest:
		// Directory §2: even a successful user bind is authentication only.
		if !s.canSearch {
			code = wire.LDAPResultInsufficientAccessRights
		} else if code != wire.LDAPResultUnavailableCriticalExtension {
			code = s.search(w, m, req)
		}
		// RFC 4511 §4.11: an abandoned search has no final response.
		if code != wire.LDAPResultCanceled {
			w.Write(wire.NewSearchResultDoneResponse(code))
		}
	case msg.ExtendedRequest:
		// RFC 4511 §4.14: TLS is already in effect.
		if req.RequestName() == wire.NoticeOfStartTLS {
			code = wire.LDAPResultOperationsError
		}
		w.Write(wire.NewExtendedResponse(code))
	// RFC 4511 §§4.6–4.10: return the operation's own response type without mutating state.
	case msg.AddRequest:
		w.Write(wire.NewAddResponse(code))
	case msg.DelRequest:
		w.Write(wire.NewDeleteResponse(code))
	case msg.ModifyRequest:
		w.Write(wire.NewModifyResponse(code))
	case msg.ModifyDNRequest:
		w.Write(msg.ModifyDNResponse(wire.NewResponse(code)))
	case msg.CompareRequest:
		w.Write(wire.NewCompareResponse(code))
	default:
		// RFC 4511 §4.1.1: terminate unexpected protocol exchanges.
		_ = conn.Close()
	}
}

func (s *session) bind(req msg.BindRequest, ip string) int {
	// RFC 4513 §§5.1, 6.3: rate-limit both identities by the TCP peer.
	if !s.limiter.Allow(ip) {
		return wire.LDAPResultBusy
	}
	if req.AuthenticationChoice() != "simple" {
		return wire.LDAPResultAuthMethodNotSupported
	}
	name, password := string(req.Name()), string(req.AuthenticationSimple())
	// RFC 4513 §5.1.1: anonymous state carries no search rights.
	if name == "" && password == "" {
		return wire.LDAPResultSuccess
	}
	// RFC 4513 §5.1.2: never treat an empty password as a successful login.
	if name == "" || password == "" {
		return wire.LDAPResultInvalidCredentials
	}
	username := name
	// RFC 4514 §3: parse the full DN and accept only direct uid children.
	// A bare Autentico username is also accepted for legacy clients.
	if strings.Contains(name, "=") {
		identity, err := dn.ParseDN(name)
		if err != nil {
			return wire.LDAPResultInvalidCredentials
		}
		if identity.EqualFold(s.service) {
			if len(password) > 72 || credentialhash.Verify(s.hash, password) != nil {
				return wire.LDAPResultInvalidCredentials
			}
			s.canSearch = true
			audit.Log(audit.EventLoginSuccess, nil, audit.TargetSettings, "", audit.Detail("method", "ldap_service"), ip)
			return wire.LDAPResultSuccess
		}
		if len(identity.RDNs) != len(s.users.RDNs)+1 || !s.users.AncestorOfFold(identity) || len(identity.RDNs[0].Attributes) != 1 {
			return wire.LDAPResultInvalidCredentials
		}
		rdn := identity.RDNs[0].Attributes[0]
		if !strings.EqualFold(rdn.Type, "uid") || rdn.Value == "" {
			return wire.LDAPResultInvalidCredentials
		}
		username = rdn.Value
	}
	// Directory §2: verify the live membership, login policy and current name
	// under the credential writer. Never issue browser sessions or tokens.
	usr, err := user.AuthenticateUserWithPolicy(username, password, func(tx *sql.Tx, id string) error {
		cfg := config.Get()
		if cfg.RequireMfa || (cfg.AuthMode != "password" && cfg.AuthMode != "password_and_passkey") {
			return errors.New("password-only bind disabled")
		}
		var eligible int
		return tx.QueryRow(`SELECT 1 FROM users u
			JOIN user_groups ug ON ug.user_id=u.id JOIN groups g ON g.id=ug.group_id
			WHERE u.id=? AND u.username=? AND u.deactivated_at IS NULL AND u.totp_verified=0
			AND (?=0 OR u.is_email_verified=1 OR u.role='admin')
			AND g.name IN (SELECT value FROM json_each(?)) LIMIT 1`,
			id, username, cfg.RequireEmailVerification, s.allowed).Scan(&eligible)
	})
	// RFC 4513 §5.1.3: use one result for absent, locked, disallowed and invalid users.
	if err != nil {
		return wire.LDAPResultInvalidCredentials
	}
	audit.Log(audit.EventLoginSuccess, usr, audit.TargetUser, usr.ID, audit.Detail("method", "ldap"), ip)
	return wire.LDAPResultSuccess
}

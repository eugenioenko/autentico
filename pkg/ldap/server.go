// Package ldap exposes the read-only directory profile in rfc/ldap.md.
package ldap

import (
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/ratelimit"
	dn "github.com/go-ldap/ldap/v3"
	wire "github.com/vjeantet/ldapserver"
	"golang.org/x/crypto/bcrypt"
)

// RFC 4513 §6.3: suppress upstream diagnostics, including decoder errors
// which can contain client-supplied data. Audit only structured bind outcomes.
func init() { wire.Logger = wire.DiscardingLogger }

type directory struct {
	base, users, groups, service *dn.DN
	allowed, hash                string
	tls                          *tls.Config
	limiter                      *ratelimit.Store
}

func newDirectory(cfg config.LDAPConfig, limiter *ratelimit.Store) (*directory, error) {
	// RFC 4514 §3: the naming context and service identity must be distinct DNs.
	base, err := dn.ParseDN(cfg.BaseDN)
	if err != nil || len(base.RDNs) == 0 {
		return nil, errors.New("invalid AUTENTICO_LDAP_BASE_DN")
	}
	users := child(base, "ou", "users")
	groups := child(base, "ou", "groups")
	service, err := dn.ParseDN(cfg.BindDN)
	// Directory §1: reserve a single service identity outside the user/group trees.
	if err != nil || len(service.RDNs) != len(base.RDNs)+1 || !base.AncestorOfFold(service) ||
		len(service.RDNs[0].Attributes) != 1 || !strings.EqualFold(service.RDNs[0].Attributes[0].Type, "cn") || service.RDNs[0].Attributes[0].Value == "" {
		return nil, errors.New("AUTENTICO_LDAP_BIND_DN must be cn=<service>,<base DN>")
	}
	// RFC 4513 §5.1.3: never fall back to a plaintext or empty credential.
	if len(cfg.BindPasswordHash) != 60 || !errors.Is(bcrypt.CompareHashAndPassword([]byte(cfg.BindPasswordHash), nil), bcrypt.ErrMismatchedHashAndPassword) {
		return nil, errors.New("AUTENTICO_LDAP_BIND_PASSWORD_HASH must be a bcrypt hash of a nonempty password")
	}
	// Directory §2: an empty allowlist denies access. Names are exact, never globs.
	names := strings.Split(cfg.AllowedGroups, ",")
	for i, name := range names {
		names[i] = strings.TrimSpace(name)
		if names[i] == "" {
			return nil, errors.New("AUTENTICO_LDAP_ALLOWED_GROUPS requires nonempty group names")
		}
	}
	allowed, _ := json.Marshal(names)
	// RFC 4513 §3: require an independent certificate and key even for StartTLS.
	cert, err := base64.StdEncoding.DecodeString(cfg.TLSCertificate)
	if err != nil {
		return nil, errors.New("invalid AUTENTICO_LDAP_TLS_CERTIFICATE")
	}
	key, err := base64.StdEncoding.DecodeString(cfg.TLSPrivateKey)
	if err != nil {
		return nil, errors.New("invalid AUTENTICO_LDAP_TLS_PRIVATE_KEY")
	}
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return nil, errors.New("LDAP requires a matching base64 PEM TLS certificate and private key")
	}
	return &directory{
		base: base, users: users, groups: groups, service: service,
		allowed: string(allowed), hash: cfg.BindPasswordHash, limiter: limiter,
		tls: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12},
	}, nil
}

// Server owns the listeners and drains their handlers before SQLite closes.
type Server struct {
	endpoints []*endpoint
}

type endpoint struct {
	*directory
	listener net.Listener
	server   *wire.Server
	done     chan struct{}
}

// Start opens every configured socket before publishing any of them.
func Start(cfg config.LDAPConfig, limiter *ratelimit.Store) (*Server, error) {
	s := &Server{}
	// Directory §1: no listeners or LDAP prerequisites unless explicitly enabled.
	if !cfg.Enabled {
		return s, nil
	}
	d, err := newDirectory(cfg, limiter)
	if err != nil {
		return nil, err
	}
	for _, transport := range []struct {
		addr     string
		startTLS bool
	}{{cfg.ListenAddr, true}, {cfg.LDAPSListenAddr, false}} {
		// Directory §1: an explicitly empty address disables that transport.
		if transport.addr == "" {
			continue
		}
		l, err := net.Listen("tcp", transport.addr)
		if err != nil {
			for _, ep := range s.endpoints {
				_ = ep.listener.Close()
			}
			return nil, fmt.Errorf("open LDAP listener: %w", err)
		}
		// RFC 4513 §3: every dispatched operation goes through TLS. The
		// StartTLS port accepts only the upgrade before the TLS handshake.
		ep := &endpoint{directory: d, listener: orderedListener{tls.NewListener(l, d.tls)}, done: make(chan struct{})}
		ep.server = wire.NewServerWithHandlerSource(ep)
		if transport.startTLS {
			ep.server.OnNewConnection = startTLS
		}
		ep.server.ReadTimeout = time.Minute
		ep.server.MaxMessageSize = maxMessageSize
		s.endpoints = append(s.endpoints, ep)
	}
	if len(s.endpoints) == 0 {
		return nil, errors.New("LDAP enabled without a listener address")
	}
	for _, ep := range s.endpoints {
		slog.Info("LDAP listening", "address", ep.listener.Addr().String())
		go func() {
			defer close(ep.done)
			// RFC 4511 §5.3: closing the listener terminates the accept loop.
			if err := ep.server.Serve(ep.listener); err != nil && !errors.Is(err, net.ErrClosed) {
				slog.Error("LDAP listener stopped", "error", err)
			}
		}()
	}
	return s, nil
}

func (s *Server) Close() {
	for _, ep := range s.endpoints {
		// RFC 4511 §5.3: stop accepting before waiting for per-client goroutines.
		_ = ep.listener.Close()
	}
	for _, ep := range s.endpoints {
		<-ep.done
		ep.server.Stop()
	}
}

// RFC 4513 §4: each new transport starts without directory access.
func (ep *endpoint) GetHandler() wire.Handler {
	return &session{directory: ep.directory, pending: make(chan struct{}, 8)}
}

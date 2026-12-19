package ldap

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
	"github.com/eugenioenko/autentico/pkg/ratelimit"
	testutils "github.com/eugenioenko/autentico/tests/utils"
	client "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

const (
	base    = "dc=example,dc=test"
	service = "cn=reader," + base
	users   = "ou=users," + base
	groups  = "ou=groups," + base
	alice   = "uid=alice," + users
)

func hash(t *testing.T, value string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(value), bcrypt.MinCost)
	require.NoError(t, err)
	return string(h)
}

func settings(t *testing.T) (config.LDAPConfig, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(cert))
	return config.LDAPConfig{
		Enabled: true, ListenAddr: "127.0.0.1:0", LDAPSListenAddr: "127.0.0.1:0",
		BaseDN: base, BindDN: service, BindPasswordHash: hash(t, "reader-secret"), AllowedGroups: "nas, staff, NAS",
		TLSCertificate: base64.StdEncoding.EncodeToString(cert),
		TLSPrivateKey:  base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
	}, &tls.Config{RootCAs: pool, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}
}

func TestStartup(t *testing.T) {
	limiter := ratelimit.NewStore(0, 0, 0, 0)
	s, err := Start(config.LDAPConfig{}, limiter)
	require.NoError(t, err)
	require.Empty(t, s.endpoints)
	s.Close()
	cfg, _ := settings(t)
	for name, change := range map[string]func(*config.LDAPConfig){
		"no listener":             func(c *config.LDAPConfig) { c.ListenAddr = ""; c.LDAPSListenAddr = "" },
		"invalid second listener": func(c *config.LDAPConfig) { c.LDAPSListenAddr = "invalid" },
		"invalid key":             func(c *config.LDAPConfig) { c.TLSPrivateKey = "secret!" },
		"missing certificate":     func(c *config.LDAPConfig) { c.TLSCertificate = "" },
		"empty base":              func(c *config.LDAPConfig) { c.BaseDN = "" },
		"outside service":         func(c *config.LDAPConfig) { c.BindDN = "cn=reader,dc=elsewhere" },
		"shadow user":             func(c *config.LDAPConfig) { c.BindDN = alice },
		"missing groups":          func(c *config.LDAPConfig) { c.AllowedGroups = " " },
		"plaintext password":      func(c *config.LDAPConfig) { c.BindPasswordHash = "secret!" },
	} {
		t.Run(name, func(t *testing.T) {
			bad := cfg
			change(&bad)
			_, err := Start(bad, limiter)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "secret!")
		})
	}
	cfg.ListenAddr = ""
	s, err = Start(cfg, limiter)
	require.NoError(t, err)
	require.Len(t, s.endpoints, 1)
	s.Close()
}

func execSQL(t *testing.T, query string, args ...any) {
	t.Helper()
	_, err := db.GetDB().Exec(query, args...)
	require.NoError(t, err)
}

func fixture(t *testing.T, limiter *ratelimit.Store) (*Server, *tls.Config) {
	t.Helper()
	testutils.WithTestDB(t)
	testutils.WithConfigOverride(t, func() {
		config.Values.AuthMode = "password"
		config.Values.RequireMfa = false
		config.Values.RequireEmailVerification = false
		config.Values.AuthAccountLockoutMaxAttempts = 2
		config.Values.AuthAccountLockoutDuration = time.Minute
		config.Values.AuditLogRetentionStr = "1h"
	})
	cfg, tlsCfg := settings(t)
	execSQL(t, `INSERT INTO users(id,username,password,email) VALUES ('1','alice',?,'a@example.test'),('2','bob',?,'b@example.test')`, hash(t, "alice-secret"), hash(t, "bob-secret"))
	execSQL(t, `INSERT INTO groups(id,name) VALUES ('a','nas'),('b','staff'),('c','private')`)
	execSQL(t, `INSERT INTO user_groups(user_id,group_id) VALUES ('1','a'),('1','b'),('2','c')`)
	s, err := Start(cfg, limiter)
	require.NoError(t, err)
	t.Cleanup(s.Close)
	return s, tlsCfg
}

func connect(t *testing.T, s *Server, index int, tlsCfg *tls.Config) *client.Conn {
	t.Helper()
	scheme := "ldap://"
	if index == 1 {
		scheme = "ldaps://"
	}
	c, err := client.DialURL(scheme+s.endpoints[index].listener.Addr().String(), client.DialWithTLSConfig(tlsCfg))
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	c.SetTimeout(3 * time.Second)
	return c
}

func query(base string, scope int, filter string, attrs ...string) *client.SearchRequest {
	return client.NewSearchRequest(base, scope, client.NeverDerefAliases, 0, 0, false, filter, attrs, nil)
}
func result(t *testing.T, err error, code uint16) {
	t.Helper()
	require.True(t, client.IsErrorWithCode(err, code), "want LDAP result %d, got %v", code, err)
}

func TestDirectoryOverTLS(t *testing.T) {
	s, tlsCfg := fixture(t, ratelimit.NewStore(0, 0, 0, 0))
	for index, transport := range []string{"StartTLS", "LDAPS"} {
		t.Run(transport, func(t *testing.T) {
			c := connect(t, s, index, tlsCfg)
			if index == 0 {
				require.NoError(t, c.StartTLS(tlsCfg))
			}
			search := query(users, client.ScopeSingleLevel, "(&(objectClass=posixAccount)(|(uid=al*ce)(uid=bob))(!(sn=other)))", "uid", "uidNumber", "gidNumber", "memberOf", "userPassword")
			_, err := c.Search(search)
			result(t, err, client.LDAPResultInsufficientAccessRights)
			require.NoError(t, c.Bind(service, "reader-secret"))
			r, err := c.Search(search)
			require.NoError(t, err)
			require.Len(t, r.Entries, 1)
			e := r.Entries[0]
			require.Equal(t, alice, e.DN)
			require.Equal(t, "alice", e.GetAttributeValue("uid"))
			require.Equal(t, "10001", e.GetAttributeValue("uidNumber"))
			require.Equal(t, "10001", e.GetAttributeValue("gidNumber"))
			require.ElementsMatch(t, []string{"cn=nas," + groups, "cn=staff," + groups}, e.GetAttributeValues("memberOf"))
			require.Len(t, e.Attributes, 4)
			r, err = c.Search(query(base, client.ScopeWholeSubtree, "(&(objectClass=posixGroup)(memberUid=alice))", "cn", "memberUid"))
			require.NoError(t, err)
			require.Len(t, r.Entries, 2)
			require.Equal(t, []string{"alice"}, r.Entries[0].GetAttributeValues("memberUid"))
			r, err = c.Search(query(alice, client.ScopeBaseObject, "(objectClass=inetOrgPerson)", "mail"))
			require.NoError(t, err)
			require.Len(t, r.Entries, 1)
			require.Equal(t, "a@example.test", r.Entries[0].GetAttributeValue("mail"))
			result(t, c.Del(client.NewDelRequest(alice, nil)), client.LDAPResultUnwillingToPerform)
			add := client.NewAddRequest("uid=other,"+users, nil)
			add.Attribute("uid", []string{"other"})
			result(t, c.Add(add), client.LDAPResultUnwillingToPerform)
			edit := client.NewModifyRequest(alice, nil)
			edit.Replace("mail", []string{"other@example.test"})
			result(t, c.Modify(edit), client.LDAPResultUnwillingToPerform)
			result(t, c.ModifyDN(client.NewModifyDNRequest(alice, "uid=other", true, "")), client.LDAPResultUnwillingToPerform)
			result(t, c.Bind(service, "wrong"), client.LDAPResultInvalidCredentials)
			_, err = c.Search(search)
			result(t, err, client.LDAPResultInsufficientAccessRights)
			require.NoError(t, c.Bind(service, "reader-secret"))
			require.NoError(t, c.Bind(alice, "alice-secret"))
			_, err = c.Search(search)
			result(t, err, client.LDAPResultInsufficientAccessRights)
			require.NoError(t, c.Bind("alice", "alice-secret"))
		})
	}
}

func TestBindPolicy(t *testing.T) {
	s, tlsCfg := fixture(t, ratelimit.NewStore(0, 0, 0, 0))
	untrusted := connect(t, s, 0, tlsCfg)
	wrongHost := tlsCfg.Clone()
	wrongHost.ServerName = "wrong.example"
	require.Error(t, untrusted.StartTLS(wrongHost))
	plain := connect(t, s, 0, tlsCfg)
	result(t, plain.Bind(service, "reader-secret"), client.LDAPResultConfidentialityRequired)
	c := connect(t, s, 1, tlsCfg)
	result(t, c.UnauthenticatedBind(service), client.LDAPResultInvalidCredentials)
	result(t, c.Bind("uid=alice,dc=other", "alice-secret"), client.LDAPResultInvalidCredentials)
	result(t, c.Bind("bob", "bob-secret"), client.LDAPResultInvalidCredentials)
	result(t, c.Bind("alice", "bad"), client.LDAPResultInvalidCredentials)
	result(t, c.Bind("alice", "bad"), client.LDAPResultInvalidCredentials)
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	execSQL(t, "UPDATE users SET locked_until=NULL,failed_login_attempts=0,totp_verified=1 WHERE id='1'")
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	execSQL(t, "UPDATE users SET totp_verified=0 WHERE id='1'")
	config.Values.RequireMfa = true
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	config.Values.RequireMfa = false
	config.Values.AuthMode = "passkey_only"
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	config.Values.AuthMode = "password"
	config.Values.RequireEmailVerification = true
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	var lastLogin *time.Time
	require.NoError(t, db.GetDB().QueryRow("SELECT last_login FROM users WHERE id='1'").Scan(&lastLogin))
	require.Nil(t, lastLogin, "denied binds must not record a successful login")
	execSQL(t, "UPDATE users SET is_email_verified=1 WHERE id='1'")
	require.NoError(t, c.Bind("alice", "alice-secret"))
	execSQL(t, "DELETE FROM user_groups WHERE user_id='1'")
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	execSQL(t, "INSERT INTO user_groups(user_id,group_id) VALUES ('1','a')")
	execSQL(t, "UPDATE users SET deactivated_at=CURRENT_TIMESTAMP WHERE id='1'")
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultInvalidCredentials)
	require.NoError(t, c.Bind(service, "reader-secret"))
	r, err := c.Search(query(base, 2, "(|(uid=*)(memberUid=*))"))
	require.NoError(t, err)
	require.Empty(t, r.Entries)
	var successes, failures, leaks int
	require.NoError(t, db.GetDB().QueryRow(`SELECT SUM(event='login_success'), SUM(event='login_failed'), SUM(detail LIKE '%secret%') FROM audit_logs`).Scan(&successes, &failures, &leaks))
	require.Equal(t, 2, successes)
	require.Positive(t, failures)
	require.Zero(t, leaks)
}

func TestBindRateLimit(t *testing.T) {
	s, tlsCfg := fixture(t, ratelimit.NewStore(0.01, 1, 1, 1))
	c := connect(t, s, 1, tlsCfg)
	require.NoError(t, c.Bind(service, "reader-secret"))
	result(t, c.Bind("alice", "alice-secret"), client.LDAPResultBusy)
	_, err := c.Search(query(base, 2, "(objectClass=*)"))
	result(t, err, client.LDAPResultInsufficientAccessRights)
}

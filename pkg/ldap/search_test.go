package ldap

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/ratelimit"
	client "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
	msg "github.com/vjeantet/goldap/message"
)

func TestFilterSemantics(t *testing.T) {
	e := entry{attrs: map[string][]string{"uid": {"alice"}}}
	require.Equal(t, yes, matches(e, msg.FilterPresent("UID")))
	require.Equal(t, no, matches(e, msg.FilterPresent("mail")))
	require.Equal(t, unknown, matches(e, msg.FilterNot{Filter: msg.FilterPresent("userPassword")}))
	require.Equal(t, yes, matches(e, msg.FilterOr{msg.FilterPresent("unknown"), msg.FilterPresent("uid")}))
	require.Equal(t, no, matches(e, msg.FilterAnd{msg.FilterPresent("unknown"), msg.FilterPresent("mail")}))
	parts := []msg.Substring{msg.SubstringInitial("a"), msg.SubstringAny("li"), msg.SubstringFinal("ce")}
	require.True(t, substring("Alice", parts, false))
	require.False(t, substring("Alice", parts, true))
	require.False(t, substring("aceli", parts, false))
}

// RFC 4511 §5.1: go-ldap v3.4.15 emits BER TRUE (01) for typesOnly and
// criticality. These test requests have fixed ASCII values, so replace the
// BOOLEAN TLV with LDAP TRUE (ff) before sending through TLS.
type ldapBooleanConn struct{ net.Conn }

func (c ldapBooleanConn) Write(b []byte) (int, error) {
	return c.Conn.Write(bytes.ReplaceAll(b, []byte{1, 1, 1}, []byte{1, 1, 0xff}))
}

func TestSearchScopesAndLimits(t *testing.T) {
	s, cfg := fixture(t, ratelimit.NewStore(0, 0, 0, 0))
	socket, err := tls.Dial("tcp", s.endpoints[1].listener.Addr().String(), cfg)
	require.NoError(t, err)
	c := client.NewConn(ldapBooleanConn{socket}, true)
	c.Start()
	c.SetTimeout(3 * time.Second)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.Bind(service, "reader-secret"))
	r, err := c.Search(query("", 0, "(objectClass=*)", "namingContexts"))
	require.NoError(t, err)
	require.Len(t, r.Entries, 1)
	require.Equal(t, base, r.Entries[0].GetAttributeValue("namingContexts"))
	r, err = c.Search(query(base, 1, "(ou=*)", "1.1"))
	require.NoError(t, err)
	require.Len(t, r.Entries, 2)
	require.Empty(t, r.Entries[0].Attributes)
	req := query(users, 2, "(uid=alice)", "uid")
	req.TypesOnly = true
	r, err = c.Search(req)
	require.NoError(t, err)
	require.Len(t, r.Entries, 1)
	require.Len(t, r.Entries[0].Attributes, 1)
	require.Empty(t, r.Entries[0].Attributes[0].Values)
	req = query(groups, 1, "(objectClass=posixGroup)")
	req.SizeLimit = 1
	_, err = c.Search(req)
	result(t, err, client.LDAPResultSizeLimitExceeded)
	_, err = c.Search(query("dc=wrong", 2, "(objectClass=*)"))
	result(t, err, client.LDAPResultNoSuchObject)
	_, err = c.Search(query("uid=bob,"+users, 0, "(objectClass=*)"))
	result(t, err, client.LDAPResultNoSuchObject)
	req = query(base, 2, "(uid=alice)")
	req.Controls = []client.Control{client.NewControlString("1.2.3.4", true, "")}
	_, err = c.Search(req)
	result(t, err, client.LDAPResultUnavailableCriticalExtension)
	execSQL(t, `UPDATE users SET username='alice,admin' WHERE id='1'`)
	r, err = c.Search(query(users, 2, "(uid=alice,admin)"))
	require.NoError(t, err)
	require.Len(t, r.Entries, 1)
	require.Equal(t, `uid=alice\,admin,`+users, r.Entries[0].DN)
	require.NoError(t, c.Bind(r.Entries[0].DN, "alice-secret"))
}

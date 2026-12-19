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
	critical := []client.Control{client.NewControlString("1.2.3.4", true, "")}
	denied := query(base, 2, "(uid=alice)")
	denied.Controls = critical
	_, err = c.Search(denied)
	result(t, err, client.LDAPResultUnavailableCriticalExtension)
	upgrade := client.NewExtendedRequest("1.3.6.1.4.1.1466.20037", nil)
	upgrade.Controls = critical
	_, err = c.Extended(upgrade)
	result(t, err, client.LDAPResultUnavailableCriticalExtension)
	require.NoError(t, c.Bind(service, "reader-secret"))
	_, err = c.SimpleBind(client.NewSimpleBindRequest(service, "reader-secret", critical))
	result(t, err, client.LDAPResultUnavailableCriticalExtension)
	_, err = c.Search(query(base, 2, "(uid=alice)"))
	result(t, err, client.LDAPResultInsufficientAccessRights)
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

func TestDirectoryNames(t *testing.T) {
	s, cfg := fixture(t, ratelimit.NewStore(0, 0, 0, 0))
	c := connect(t, s, 1, cfg)
	execSQL(t, "INSERT INTO groups(id,name) VALUES ('d','NAS')")
	execSQL(t, "UPDATE users SET username='Alice' WHERE id='2'")
	execSQL(t, "INSERT INTO user_groups(user_id,group_id) VALUES ('2','b')")
	require.NoError(t, c.Bind(service, "reader-secret"))
	for _, name := range []string{"nas", "NAS"} {
		r, err := c.Search(query("cn="+name+","+groups, 0, "(objectClass=*)"))
		require.NoError(t, err)
		require.Len(t, r.Entries, 1)
		require.Equal(t, name, r.Entries[0].GetAttributeValue("cn"))
	}
	for name, number := range map[string]string{"alice": "10001", "Alice": "10002"} {
		for _, request := range []*client.SearchRequest{
			query("UID="+name+",OU=Users,"+base, 0, "(objectClass=*)"),
			query(users, 2, "(uid="+name+")"),
		} {
			r, err := c.Search(request)
			require.NoError(t, err)
			require.Len(t, r.Entries, 1)
			require.Equal(t, number, r.Entries[0].GetAttributeValue("uidNumber"))
		}
	}
	for _, filter := range []string{"(memberOf=cn=nas, ou=groups, dc=example, dc=test)", `(memberOf=CN=na\5c73,OU=Groups,DC=Example,DC=test)`} {
		r, err := c.Search(query(users, 2, filter))
		require.NoError(t, err)
		require.Len(t, r.Entries, 1)
		require.Equal(t, alice, r.Entries[0].DN)
	}
	r, err := c.Search(query(users, 2, "(memberOf=cn=NAS,"+groups+")"))
	require.NoError(t, err)
	require.Empty(t, r.Entries)
	require.NoError(t, c.Bind("UID=Alice,OU=Users,"+base, "bob-secret"))
	result(t, c.Bind(alice, "bob-secret"), client.LDAPResultInvalidCredentials)
	execSQL(t, "UPDATE users SET username='team=blue' WHERE id='1'")
	require.NoError(t, c.Bind("team=blue", "alice-secret"))
	require.NoError(t, c.Bind(service, "reader-secret"))
	r, err = c.Search(query(users, 2, "(uid=team=blue)"))
	require.NoError(t, err)
	require.Len(t, r.Entries, 1)
	require.NoError(t, c.Bind(r.Entries[0].DN, "alice-secret"))
	execSQL(t, "UPDATE users SET username=? WHERE id='1'", service)
	result(t, c.Bind(service, "alice-secret"), client.LDAPResultInvalidCredentials)
}

package ldap

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/eugenioenko/autentico/pkg/ratelimit"
	ber "github.com/go-asn1-ber/asn1-ber"
	dn "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
	msg "github.com/vjeantet/goldap/message"
	wire "github.com/vjeantet/ldapserver"
)

func TestStartTLSFraming(t *testing.T) {
	s, _ := fixture(t, ratelimit.NewStore(0, 0, 0, 0))
	const id = "\x02\x01\x01"
	const name = "\x80\x16" + "1.3.6.1.4.1.1466.20037"
	const op = "\x77\x18" + name
	for _, frame := range []string{
		"\x30\x80" + id + op + "\x00\x00",                // indefinite envelope
		"\x30\x1f" + id + "\x77\x80" + name + "\x00\x00", // indefinite request
		"\x30\x82\x10\x00",                               // exceeds the 4096 byte total cap
	} {
		c, err := net.Dial("tcp", s.endpoints[0].listener.Addr().String())
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		require.NoError(t, c.SetDeadline(time.Now().Add(2*time.Second)))
		_, err = c.Write([]byte(frame))
		require.NoError(t, err)
		n, err := c.Read(make([]byte, 1))
		require.Zero(t, n)
		require.Error(t, err)
		require.NotErrorIs(t, err, os.ErrDeadlineExceeded)
	}
	// RFC 4511 §5.1 permits definite long-form lengths.
	c, err := net.Dial("tcp", s.endpoints[0].listener.Addr().String())
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	require.NoError(t, c.SetDeadline(time.Now().Add(2*time.Second)))
	_, err = c.Write([]byte("\x30\x81\x1d" + id + op))
	require.NoError(t, err)
	response, err := ber.ReadPacket(c)
	require.NoError(t, err)
	require.Equal(t, int64(0), response.Children[1].Children[0].Value)
}

func TestBlockedResponseDeadline(t *testing.T) {
	for _, op := range []msg.ProtocolOp{wire.NewSearchResultEntry(alice), wire.NewSearchResultDoneResponse(0)} {
		server, peer := net.Pipe()
		// Protect the test itself if a regression removes the deadline.
		timer := time.AfterFunc(2*time.Second, func() { _ = peer.Close() })
		w := replyWriter{conn: server, id: 1, deadline: time.Now().Add(25 * time.Millisecond)}
		w.Write(op)
		timer.Stop()
		_ = peer.Close()
		require.ErrorIs(t, w.err, os.ErrDeadlineExceeded)
	}
}

type observedSession struct {
	*session
	abandoned chan struct{}
	finished  chan struct{}
}

func (s observedSession) ServeLDAP(w wire.ResponseWriter, m *wire.Message) {
	s.session.ServeLDAP(w, m)
	if m.MessageID().Int() == 1 {
		close(s.finished)
	}
	if _, ok := m.ProtocolOp().(msg.AbandonRequest); ok {
		close(s.abandoned)
	}
}

// Base-object root DSE search, message ID 1, filter (objectClass=*).
const rootSearch = "\x30\x25\x02\x01\x01\x63\x20\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01\x01\x01\x01\x00\x87\x0bobjectClass\x30\x00"

// Hold operations behind a gate until the trailing Abandon is processed.
// This lets the test queue an entire pipeline without relying on sleeps.
func pipeline(t *testing.T, frames []byte, target int, critical bool) (net.Conn, <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	gate := make(chan struct{})
	handler := observedSession{
		session: &session{
			directory: &directory{base: &dn.DN{}, limiter: ratelimit.NewStore(0, 0, 0, 0)},
			tail:      gate,
			pending:   make(chan struct{}, 8),
			canSearch: true,
		},
		abandoned: make(chan struct{}),
		finished:  make(chan struct{}),
	}
	srv := wire.NewServer()
	srv.Handle(handler)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = srv.Serve(orderedListener{l}) }()
	t.Cleanup(func() { _ = l.Close(); <-stopped; srv.Stop() })
	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	require.NoError(t, c.SetDeadline(time.Now().Add(3*time.Second)))

	defer close(gate)
	abandon := msg.NewLDAPMessageWithProtocolOp(msg.AbandonRequest(target))
	abandon.SetMessageID(4)
	if critical {
		abandon.SetControls(&msg.Controls{msg.NewControl("1.2.3.4", true, nil)})
	}
	packet, err := abandon.Write()
	require.NoError(t, err)
	_, err = c.Write(append(frames, packet.Bytes()...))
	require.NoError(t, err)
	select {
	case <-handler.abandoned:
		return c, handler.finished
	case <-time.After(2 * time.Second):
		t.Fatal("Abandon stalled behind the search")
		return nil, nil
	}
}

func TestPipelinedRebindBeforeSearch(t *testing.T) {
	// Start with service rights. An anonymous rebind (ID 1) must revoke
	// them before the search (ID 2). Abandon targets an unrelated ID.
	const anonymous = "\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\x00\x80\x00"
	search := []byte(rootSearch)
	search[4] = 2
	c, _ := pipeline(t, append([]byte(anonymous), search...), 3, false)
	for _, want := range []struct{ id, code int64 }{{1, wire.LDAPResultSuccess}, {2, wire.LDAPResultInsufficientAccessRights}} {
		response, err := ber.ReadPacket(c)
		require.NoError(t, err)
		require.Equal(t, want.id, response.Children[0].Value)
		require.Equal(t, want.code, response.Children[1].Children[0].Value)
	}
}

func TestPipelinedAbandon(t *testing.T) {
	for _, critical := range []bool{false, true} {
		search := []byte(rootSearch)
		c, finished := pipeline(t, search, 1, critical)
		// A subsequent search proves there is no response for the Abandon
		// itself or for a successfully abandoned message ID.
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("search did not finish")
		}
		search[4] = 3
		_, err := c.Write(search)
		require.NoError(t, err)
		response, err := ber.ReadPacket(c)
		require.NoError(t, err)
		want := int64(3)
		if critical {
			want = 1
		}
		require.Equal(t, want, response.Children[0].Value)
	}
}

func TestCloseStopsBothListenersBeforeDrain(t *testing.T) {
	s := &Server{}
	for range 2 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		srv := wire.NewServer()
		srv.Listener = l
		s.endpoints = append(s.endpoints, &endpoint{listener: l, server: srv, done: make(chan struct{})})
	}
	// Keep the first accept loop from completing until the second listener
	// has stopped accepting. A single-pass shutdown would block here.
	first, second := s.endpoints[0], s.endpoints[1]
	close(second.done)
	require.NoError(t, second.listener.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second)))
	stopped := make(chan struct{})
	go func() { defer close(stopped); s.Close() }()
	defer func() { close(first.done); <-stopped }()
	_, err := second.listener.Accept()
	require.ErrorIs(t, err, net.ErrClosed)
}

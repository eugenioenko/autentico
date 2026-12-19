package ldap

import (
	"bytes"
	"errors"
	"io"
	"net"
	"time"

	msg "github.com/vjeantet/goldap/message"
)

const maxMessageSize = 64 << 10

type orderedListener struct{ net.Listener }

func (l orderedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	// RFC 4513 §3: bound the initial TLS handshake.
	_ = c.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return &connection{Conn: c, registered: make(chan struct{}, 1)}, nil
}

// ldapserver registers message IDs inside its worker goroutines. Deliver
// one frame at a time until that worker enters ServeLDAP. RFC 4511 §4.11
// then allows Abandon to find a search even while it waits for the mutex.
type connection struct {
	net.Conn
	frame      bytes.Reader
	dispatched bool
	registered chan struct{}
}

func (c *connection) Read(p []byte) (int, error) {
	if c.frame.Len() == 0 {
		if c.dispatched {
			select {
			case <-c.registered:
			case <-time.After(time.Second):
				// RFC 4511 §4.1.1: a discarded malformed frame has no handler.
				return 0, errors.New("LDAP request was not dispatched")
			}
		}
		frame, _, err := readElement(c.Conn, maxMessageSize)
		if err != nil {
			return 0, err
		}
		if frame[0] != 0x30 {
			return 0, errors.New("expected LDAP message sequence")
		}
		c.frame.Reset(frame)
		c.dispatched = true
	}
	return c.frame.Read(p)
}

// RFC 4511 §5.1: the envelope and the fields of StartTLS use single-octet
// tags and definite BER lengths. Preserve the original bytes for ldapserver.
func readElement(r io.Reader, limit int) (frame, value []byte, err error) {
	var header [10]byte
	if _, err = io.ReadFull(r, header[:2]); err != nil {
		return nil, nil, err
	}
	offset, length := 2, uint64(header[1])
	if header[1]&0x80 != 0 {
		n := int(header[1] & 0x7f)
		if n == 0 || n > 8 {
			return nil, nil, errors.New("invalid LDAP length")
		}
		offset += n
		if _, err = io.ReadFull(r, header[2:offset]); err != nil {
			return nil, nil, err
		}
		length = 0
		for _, b := range header[2:offset] {
			length = length<<8 | uint64(b)
		}
	}
	// Directory §3: bound the full frame before allocating any payload.
	if limit < offset || length > uint64(limit-offset) {
		return nil, nil, errors.New("LDAP message too large")
	}
	frame = make([]byte, offset+int(length))
	copy(frame, header[:offset])
	value = frame[offset:]
	_, err = io.ReadFull(r, value)
	return frame, value, err
}

// ldapserver's queued writer returns before the TLS flush. Write each reply
// synchronously under the session lock so the same absolute deadline covers
// every entry and SearchResultDone (RFC 4511 §§4.5.1.5, 4.5.2).
type replyWriter struct {
	conn     net.Conn
	id       int
	deadline time.Time
	err      error
}

func (w *replyWriter) Write(op msg.ProtocolOp) {
	// RFC 4511 §5.3: never resume a partially written message.
	if w.err != nil {
		return
	}
	m := msg.NewLDAPMessageWithProtocolOp(op)
	m.SetMessageID(w.id)
	packet, err := m.Write()
	if err == nil {
		err = w.conn.SetWriteDeadline(w.deadline)
	}
	if err == nil {
		_, err = w.conn.Write(packet.Bytes())
	}
	if err != nil {
		w.err = err
		_ = w.conn.Close()
	}
}

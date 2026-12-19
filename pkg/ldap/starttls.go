package ldap

import (
	"bytes"
	"crypto/tls"
	"errors"
	"net"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	msg "github.com/vjeantet/goldap/message"
	wire "github.com/vjeantet/ldapserver"
)

// RFC 4511 §4.14: process the single cleartext StartTLS request before
// ldapserver starts dispatching requests concurrently. Never copy a buffered
// cleartext request or an existing authorization state across the upgrade.
func startTLS(c net.Conn) error {
	// RFC 4513 §3.1: the TLS listener hasn't started its handshake yet.
	secured := c.(*connection).Conn.(*tls.Conn)
	raw := secured.NetConn()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	// RFC 4511 §§4.1.1, 4.14.1, 5.1: require exactly a message ID and
	// one definite-length operation. No requestValue or controls.
	invalid := errors.New("expected LDAP StartTLS")
	envelope, body, err := readElement(raw, 4096)
	if err != nil || envelope[0] != 0x30 {
		return invalid
	}
	fields := bytes.NewReader(body)
	integer, number, err := readElement(fields, fields.Len())
	if err != nil || integer[0] != 0x02 {
		return invalid
	}
	id, err := ber.ParseInt64(number)
	if err != nil || id <= 0 || id > 2147483647 {
		return invalid
	}
	op, payload, err := readElement(fields, fields.Len())
	if err != nil || fields.Len() != 0 {
		return invalid
	}
	var reply msg.ProtocolOp
	const application = 0x60 // constructed, application class
	switch op[0] {
	case application | wire.ApplicationExtendedRequest:
		request := bytes.NewReader(payload)
		name, oid, err := readElement(request, request.Len())
		if err != nil || name[0] != 0x80 || request.Len() != 0 || string(oid) != string(wire.NoticeOfStartTLS) {
			return invalid
		}
		reply = wire.NewExtendedResponse(wire.LDAPResultSuccess)
	// RFC 4513 §5.1.3: reject cleartext binds and searches without dispatch.
	case application | wire.ApplicationBindRequest:
		reply = wire.NewBindResponse(wire.LDAPResultConfidentialityRequired)
	case application | wire.ApplicationSearchRequest:
		reply = wire.NewSearchResultDoneResponse(wire.LDAPResultConfidentialityRequired)
	default:
		return invalid
	}
	w := replyWriter{conn: raw, id: int(id), deadline: time.Now().Add(10 * time.Second)}
	w.Write(reply)
	if w.err != nil {
		return w.err
	}
	if op[0] != application|wire.ApplicationExtendedRequest {
		return invalid
	}
	// RFC 4513 §3.1.1: on handshake failure the hook closes the connection.
	return secured.Handshake()
}

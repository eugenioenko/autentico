package ldap

import (
	"crypto/tls"
	"errors"
	"io"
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
	secured := c.(*tls.Conn)
	raw := secured.NetConn()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	p, err := ber.ReadPacket(io.LimitReader(raw, 4096))
	if err != nil {
		return err
	}
	// RFC 4511 §§4.1.1, 4.14.1: require exactly a message ID and a single
	// extended operation, with no requestValue or controls in this profile.
	invalid := errors.New("expected LDAP StartTLS")
	if p.ClassType != ber.ClassUniversal || p.Tag != ber.TagSequence || len(p.Children) != 2 {
		return invalid
	}
	id, ok := p.Children[0].Value.(int64)
	op := p.Children[1]
	if !ok || p.Children[0].Tag != ber.TagInteger || id <= 0 || id > 2147483647 || op.ClassType != ber.ClassApplication {
		return invalid
	}
	var reply msg.ProtocolOp
	switch op.Tag {
	case wire.ApplicationExtendedRequest:
		if len(op.Children) != 1 {
			return invalid
		}
		oid := op.Children[0]
		if oid.ClassType != ber.ClassContext || oid.Tag != 0 || oid.TagType != ber.TypePrimitive || oid.Data.String() != string(wire.NoticeOfStartTLS) {
			return invalid
		}
		reply = wire.NewExtendedResponse(wire.LDAPResultSuccess)
	// RFC 4513 §5.1.3: reject cleartext binds and searches without dispatch.
	case wire.ApplicationBindRequest:
		reply = wire.NewBindResponse(wire.LDAPResultConfidentialityRequired)
	case wire.ApplicationSearchRequest:
		reply = wire.NewSearchResultDoneResponse(wire.LDAPResultConfidentialityRequired)
	default:
		return invalid
	}
	response := msg.NewLDAPMessageWithProtocolOp(reply)
	response.SetMessageID(int(id))
	packet, err := response.Write()
	if err != nil {
		return err
	}
	if _, err = raw.Write(packet.Bytes()); err != nil {
		return err
	}
	if op.Tag != wire.ApplicationExtendedRequest {
		return invalid
	}
	// RFC 4513 §3.1.1: on handshake failure the hook closes the connection.
	return secured.Handshake()
}

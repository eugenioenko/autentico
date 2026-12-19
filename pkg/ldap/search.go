package ldap

import (
	"context"
	"errors"
	"strings"
	"time"

	dn "github.com/go-ldap/ldap/v3"
	msg "github.com/vjeantet/goldap/message"
	wire "github.com/vjeantet/ldapserver"
)

func (s *session) search(w wire.ResponseWriter, m *wire.Message, req msg.SearchRequest) int {
	// RFC 4511 §§4.5.1.1–2: parse DNs structurally, including escaped RDNs.
	base, err := dn.ParseDN(string(req.BaseObject()))
	if err != nil {
		return wire.LDAPResultInvalidDNSyntax
	}
	if req.Scope() < 0 || req.Scope() > 2 {
		return wire.LDAPResultProtocolError
	}
	// RFC 4511 §§4.5.1.4–5: the server limits also apply to zero client limits.
	limit, seconds := 500, 10
	if n := int(req.SizeLimit()); n > 0 {
		limit = min(limit, n)
	}
	if n := int(req.TimeLimit()); n > 0 {
		seconds = min(seconds, n)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds)*time.Second)
	defer cancel()
	var entries []entry
	if len(base.RDNs) == 0 && req.Scope() == wire.SearchRequestScopeBaseObject {
		entries = []entry{s.rootDSE()}
	} else if s.base.EqualFold(base) || s.base.AncestorOfFold(base) {
		entries, err = s.entries(ctx)
		if errors.Is(err, errDirectoryLimit) {
			return wire.LDAPResultAdminLimitExceeded
		}
		if ctx.Err() != nil {
			return wire.LDAPResultTimeLimitExceeded
		}
		if err != nil {
			return wire.LDAPResultUnavailable
		}
	} else {
		return wire.LDAPResultNoSuchObject
	}
	found := false
	for _, e := range entries {
		// RFC 4511 §4.11: a canceled search sends no further entries.
		select {
		case <-m.Done:
			return wire.LDAPResultCanceled
		case <-ctx.Done():
			return wire.LDAPResultTimeLimitExceeded
		default:
		}
		equal := base.EqualFold(e.name)
		found = found || equal
		if !inScope(base, e.name, equal, req.Scope()) || matches(e, req.Filter()) != yes {
			continue
		}
		// RFC 4511 §4.5.2: report incomplete results explicitly.
		if limit == 0 {
			return wire.LDAPResultSizeLimitExceeded
		}
		w.Write(e.project(req.Attributes(), bool(req.TypesOnly())))
		limit--
	}
	if !found {
		return wire.LDAPResultNoSuchObject
	}
	return wire.LDAPResultSuccess
}

// RFC 4511 §4.5.1.2: one level excludes the base, subtree includes it.
func inScope(base, name *dn.DN, equal bool, scope msg.ENUMERATED) bool {
	switch scope {
	case wire.SearchRequestScopeBaseObject:
		return equal
	case wire.SearchRequestSingleLevel:
		return len(name.RDNs) == len(base.RDNs)+1 && base.AncestorOfFold(name)
	default:
		return equal || base.AncestorOfFold(name)
	}
}

// RFC 4511 §§4.5.1.6, 4.5.1.8: return only requested attributes. "1.1"
// alone requests no attributes. The root DSE's operational fields require + or a name.
func (e entry) project(attrs msg.AttributeSelection, typesOnly bool) msg.SearchResultEntry {
	out := wire.NewSearchResultEntry(e.name.String())
	for key, values := range e.attrs {
		operational := len(e.name.RDNs) == 0 && key != "objectClass"
		wanted := len(attrs) == 0 && !operational
		for _, a := range attrs {
			if strings.EqualFold(string(a), key) || a == "*" && !operational || a == "+" && operational {
				wanted = true
				break
			}
		}
		if !wanted {
			continue
		}
		var vals []msg.AttributeValue
		if !typesOnly {
			for _, v := range values {
				vals = append(vals, msg.AttributeValue(v))
			}
		}
		out.AddAttribute(msg.AttributeDescription(key), vals...)
	}
	return out
}

// RFC 4511 §4.5.1.7: undefined stays undefined under NOT.
type truth uint8

const (
	unknown truth = iota
	no
	yes
)

func matches(e entry, filter msg.Filter) truth {
	switch f := filter.(type) {
	case msg.FilterAnd:
		return combine(e, f, yes, no)
	case msg.FilterOr:
		return combine(e, f, no, yes)
	case msg.FilterNot:
		switch matches(e, f.Filter) {
		case yes:
			return no
		case no:
			return yes
		}
	case msg.FilterPresent:
		return e.any(string(f), func(string) bool { return true })
	case msg.FilterEqualityMatch:
		attr, want := string(f.AttributeDesc()), string(f.AssertionValue())
		return e.any(attr, func(v string) bool {
			// RFC 2307 §2.1: memberUid uses caseExactIA5Match.
			if strings.EqualFold(attr, "memberUid") {
				return v == want
			}
			return strings.EqualFold(v, want)
		})
	case msg.FilterSubstrings:
		attr := string(f.Type_())
		return e.any(attr, func(v string) bool { return substring(v, f.Substrings(), strings.EqualFold(attr, "memberUid")) })
	}
	return unknown
}

// RFC 4511 §4.5.1.7: FALSE dominates AND, TRUE dominates OR.
func combine(e entry, children []msg.Filter, initial, stop truth) truth {
	result := initial
	for _, child := range children {
		switch matches(e, child) {
		case stop:
			return stop
		case unknown:
			result = unknown
		}
	}
	return result
}

func (e entry) any(attr string, match func(string) bool) truth {
	// RFC 4511 §4.5.1.7: unknown attributes cannot select entries, even via NOT.
	switch strings.ToLower(attr) {
	case "objectclass", "o", "ou", "uid", "cn", "sn", "givenname", "mail", "uidnumber", "gidnumber", "homedirectory", "memberof", "memberuid", "namingcontexts", "supportedldapversion", "supportedextension":
	default:
		return unknown
	}
	for key, values := range e.attrs {
		if strings.EqualFold(key, attr) {
			for _, v := range values {
				if match(v) {
					return yes
				}
			}
		}
	}
	return no
}

// RFC 4511 §4.5.1.7.2: consume the literal components in order, without
// translating client input to a regular expression or SQL.
func substring(value string, parts []msg.Substring, exact bool) bool {
	if !exact {
		value = strings.ToLower(value)
	}
	for _, part := range parts {
		var segment string
		switch p := part.(type) {
		case msg.SubstringInitial:
			segment = string(p)
		case msg.SubstringAny:
			segment = string(p)
		case msg.SubstringFinal:
			segment = string(p)
		default:
			return false
		}
		if !exact {
			segment = strings.ToLower(segment)
		}
		switch part.(type) {
		case msg.SubstringInitial:
			if !strings.HasPrefix(value, segment) {
				return false
			}
			value = value[len(segment):]
		case msg.SubstringAny:
			_, rest, ok := strings.Cut(value, segment)
			if !ok {
				return false
			}
			value = rest
		case msg.SubstringFinal:
			return strings.HasSuffix(value, segment)
		}
	}
	return true
}

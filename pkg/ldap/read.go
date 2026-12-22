package ldap

import (
	"context"
	"errors"
	"strings"

	"github.com/eugenioenko/autentico/pkg/db"
	dn "github.com/go-ldap/ldap/v3"
	wire "github.com/vjeantet/ldapserver"
)

// Directory §3: cap membership expansion independently of the result count.
var errDirectoryLimit = errors.New("directory membership limit exceeded")

type entry struct {
	name  *dn.DN
	attrs map[string][]string
}

// RFC 4514 §2.4: never interpolate unescaped user-controlled RDN values.
func child(parent *dn.DN, attr, value string) *dn.DN {
	rdn := &dn.RelativeDN{Attributes: []*dn.AttributeTypeAndValue{{Type: attr, Value: value}}}
	return &dn.DN{RDNs: append([]*dn.RelativeDN{rdn}, parent.RDNs...)}
}

func (d *directory) entries(ctx context.Context) ([]entry, error) {
	// RFC 2307 §2.2: project only allowed groups and their active members
	// from one SQLite snapshot. No password, TOTP seed or custom claims.
	rows, err := db.GetDB().QueryContext(ctx, `
		SELECT g.name, lg.number+10000, u.username, lu.number+10000,
		       u.given_name, u.family_name, COALESCE(u.email,'')
		FROM groups g JOIN ldap_groups lg ON lg.group_id=g.id
		LEFT JOIN user_groups ug ON ug.group_id=g.id
		LEFT JOIN users u ON u.id=ug.user_id AND u.deactivated_at IS NULL
		LEFT JOIN ldap_users lu ON lu.user_id=u.id
		WHERE g.name IN (SELECT value FROM json_each(?))
		ORDER BY lg.number, lu.number LIMIT 20001`, d.allowed)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := []entry{
		{d.base, map[string][]string{"objectClass": {"top", "organization"}, "o": {"Autentico"}}},
		{d.users, map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"users"}}},
		{d.groups, map[string][]string{"objectClass": {"top", "organizationalUnit"}, "ou": {"groups"}}},
	}
	users := map[string]entry{}
	var group entry
	var currentGroup string
	for n := 0; rows.Next(); n++ {
		// RFC 4511 §4.5.2: never present a truncated snapshot as complete.
		if n >= 20000 {
			return nil, errDirectoryLimit
		}
		var name, gid string
		var username, uid, given, family *string
		var email string
		if err := rows.Scan(&name, &gid, &username, &uid, &given, &family, &email); err != nil {
			return nil, err
		}
		// RFC 2307 §2.2: posixGroup allows an empty memberUid list.
		if gid != currentGroup {
			currentGroup = gid
			group = entry{child(d.groups, "cn", name), map[string][]string{
				"objectClass": {"top", "posixGroup"}, "cn": {name}, "gidNumber": {gid},
			}}
			entries = append(entries, group)
		}
		if username == nil {
			continue
		}
		// Directory §3: fail closed if a mapping is missing.
		if uid == nil {
			return nil, errors.New("missing directory user number")
		}
		person, exists := users[*uid]
		if !exists {
			// RFC 2798 §2.2 / RFC 2307 §2.2: fill required sn, cn, homeDirectory.
			// The lowest numbered visible membership is the primary group.
			cn := strings.TrimSpace(*given + " " + *family)
			if cn == "" {
				cn = *username
			}
			sn := *family
			if sn == "" {
				sn = *username
			}
			person = entry{child(d.users, "uid", *username), map[string][]string{
				"objectClass": {"top", "person", "organizationalPerson", "inetOrgPerson", "posixAccount"},
				"uid":         {*username}, "cn": {cn}, "sn": {sn}, "uidNumber": {*uid},
				"gidNumber": {gid}, "homeDirectory": {"/home/" + *uid},
			}}
			if *given != "" {
				person.attrs["givenName"] = []string{*given}
			}
			if email != "" {
				person.attrs["mail"] = []string{email}
			}
			users[*uid] = person
			entries = append(entries, person)
		}
		group.attrs["memberUid"] = append(group.attrs["memberUid"], *username)
		person.attrs["memberOf"] = append(person.attrs["memberOf"], group.name.String())
	}
	return entries, rows.Err()
}

// RFC 4512 §5.1: the root DSE is visible only to a base-object query.
func (d *directory) rootDSE() entry {
	return entry{&dn.DN{}, map[string][]string{
		"objectClass": {"top"}, "namingContexts": {d.base.String()},
		"supportedLDAPVersion": {"3"}, "supportedExtension": {string(wire.NoticeOfStartTLS)},
	}}
}

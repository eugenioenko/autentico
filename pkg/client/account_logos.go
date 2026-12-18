package client

import (
	"errors"
	"log/slog"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/db"
)

var (
	logoHost    = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	logoRefresh sync.Mutex
	logoSources atomic.Value // space-separated CSP origins
)

// accountLogoOrigin validates admin input and rechecks stored values before
// putting them into the public Account UI header. Never include a path or query.
func accountLogoOrigin(raw string) (string, error) {
	// RFC 7591 §2: logo_uri is optional. A root-relative logo uses 'self'.
	if raw == "" {
		return "", nil
	}
	// RFC 3986 §4.2: exclude network-path references and browser backslash aliases.
	if len(raw) > 2048 || strings.HasPrefix(raw, "//") || strings.ContainsAny(raw, " \t\r\n<>\"\\") {
		return "", errors.New("invalid logo URL")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("invalid logo URL")
	}
	if strings.HasPrefix(raw, "/") {
		return "", nil
	}
	// RFC 7591 §§2, 5: retain the existing HTTPS and loopback rules.
	if u.Hostname() == "" || u.User != nil {
		return "", errors.New("expected an absolute logo URL or a path starting with /")
	}
	if err := validateWebScheme(u); err != nil {
		return "", err
	}
	origin, err := logoOrigin(u)
	if err != nil {
		return "", err
	}
	// CSP Level 3 §6.1.6: the server's own origin already matches 'self'.
	if app, err := url.Parse(config.GetBootstrap().AppURL); err == nil {
		if own, err := logoOrigin(app); err == nil && origin == own {
			return "", nil
		}
	}
	return origin, nil
}

// CSP Level 3 §2.3.1: build a host source from literal components. URL
// parsing alone permits wildcards and CSP separators in an authority.
func logoOrigin(u *url.URL) (string, error) {
	host := u.Hostname()
	if strings.HasPrefix(u.Host, "[") {
		ip, err := netip.ParseAddr(host)
		if err != nil || !ip.Is6() || ip.Zone() != "" {
			return "", errors.New("invalid logo host")
		}
		host = "[" + ip.String() + "]"
	} else if !logoHost.MatchString(host) || len(host) > 253 {
		return "", errors.New("invalid logo host")
	}
	origin := u.Scheme + "://" + strings.ToLower(host)
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return "", errors.New("invalid logo port")
		}
		// RFC 6454 §6.2: omit the default port from a serialized origin.
		if u.Scheme == "https" && n != 443 || u.Scheme == "http" && n != 80 {
			origin += ":" + strconv.FormatUint(n, 10)
		}
	}
	return origin, nil
}

// AccountLogoOrigins returns the current CSP source list without reading SQLite.
func AccountLogoOrigins() string {
	sources, _ := logoSources.Load().(string)
	return sources
}

// RefreshAccountLogoOrigins runs at startup and after committed client changes.
// Serialize reloads so an older snapshot cannot overwrite a newer one.
func RefreshAccountLogoOrigins() {
	logoRefresh.Lock()
	defer logoRefresh.Unlock()

	sources, err := loadAccountLogoOrigins()
	// CSP Level 3 §6.1.6: discard stale permissions on a failed refresh.
	if err != nil {
		slog.Error("client: cannot refresh dashboard logo origins", "error", err)
		sources = ""
	}
	logoSources.Store(sources)
}

func loadAccountLogoOrigins() (string, error) {
	rows, err := db.GetDB().Query(`SELECT logo_uri FROM clients WHERE `+accountAppFilter+` AND logo_uri <> ''`, config.AdminClientID, config.AccountClientID)
	if err != nil {
		return "", err
	}
	defer func() { _ = rows.Close() }()
	var sources []string
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return "", err
		}
		// RFC 7591 §5: older registrations may predate strict host validation.
		if origin, err := accountLogoOrigin(raw); err == nil && origin != "" {
			sources = append(sources, origin)
		}
	}
	slices.Sort(sources)
	return strings.Join(slices.Compact(sources), " "), rows.Err()
}

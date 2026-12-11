package backchannel

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/rs/xid"

	"github.com/eugenioenko/autentico/pkg/audit"
	"github.com/eugenioenko/autentico/pkg/config"
	"github.com/eugenioenko/autentico/pkg/key"
)

// Back-Channel Logout URIs are registered by administrators only, so private
// network targets are allowed. Redirects are never followed: a public RP must
// not be able to bounce the request to an address the admin did not register.
var httpClient = &http.Client{
	Timeout: requestTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var inflight sync.WaitGroup

var slots = make(chan struct{}, maxConcurrent)

// NewLogoutToken builds and signs a Logout Token per Back-Channel Logout 1.0 §2.4.
func NewLogoutToken(t Target, now time.Time) (string, error) {
	// Back-Channel Logout 1.0 §2.4: a Logout Token MUST contain a sub or a sid Claim.
	if t.Subject == "" && t.SessionID == "" {
		return "", errors.New("backchannel: logout token needs sub or sid")
	}
	// Back-Channel Logout 1.0 §2.4: iss, aud, iat, exp, jti and events are REQUIRED;
	// nonce is PROHIBITED and is never set.
	claims := jwt.MapClaims{
		"iss":    config.GetBootstrap().AppAuthIssuer,
		"aud":    t.ClientID,
		"iat":    now.Unix(),
		"exp":    now.Add(tokenLifetime).Unix(),
		"jti":    xid.New().String(),
		"events": map[string]any{EventURI: map[string]any{}},
	}
	if t.Subject != "" {
		claims["sub"] = t.Subject
	}
	if t.SessionID != "" {
		claims["sid"] = t.SessionID
	}
	// Back-Channel Logout 1.0 §2.4: signed with the ID Token key; typed logout+jwt (§4.1).
	return key.Sign(claims, TokenType)
}

// Notify delivers Logout Tokens in the background. Call it only after the
// revoking transaction commits; a failed delivery never blocks logout.
func Notify(targets []Target) {
	if len(targets) == 0 {
		return
	}
	inflight.Add(1)
	go func() {
		defer inflight.Done()
		// Back-Channel Logout 1.0 §2.3: OPs are encouraged to send logout requests
		// in parallel; concurrency is capped process-wide by slots.
		for _, t := range targets {
			slots <- struct{}{}
			inflight.Add(1)
			go func(t Target) {
				defer func() {
					<-slots
					inflight.Done()
				}()
				deliver(t)
			}(t)
		}
	}()
}

// Wait blocks until in-flight deliveries finish. Each is bounded by requestTimeout.
func Wait() { inflight.Wait() }

func deliver(t Target) {
	err := send(t)
	if err == nil {
		return
	}
	// Back-Channel Logout 1.0 §2.5: the OP SHOULD NOT retransmit except after
	// recoverable errors; deliveries are sent once and failures are recorded.
	slog.Warn("backchannel: logout delivery failed", "client_id", t.ClientID, "error", err)
	audit.Log(audit.EventBackchannelLogoutFailed, nil, audit.TargetClient, t.ClientID,
		audit.Detail("reason", err.Error()), "")
}

func send(t Target) error {
	token, err := NewLogoutToken(t, time.Now())
	if err != nil {
		return err
	}
	// Back-Channel Logout 1.0 §2.5: HTTP POST to the registered URI with an
	// application/x-www-form-urlencoded body carrying logout_token. The URI,
	// including any query component (§2.2), is used exactly as registered.
	form := url.Values{}
	form.Set("logout_token", token)
	req, err := http.NewRequest(http.MethodPost, t.URI, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("invalid backchannel_logout_uri")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := httpClient.Do(req)
	if err != nil {
		return errors.New(failureReason(err))
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	// Back-Channel Logout 1.0 §2.8: 200 OK means success; OPs should also accept 204.
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// failureReason maps transport errors to fixed categories: their text can
// quote response bytes or certificate details sent by the RP.
func failureReason(err error) string {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "request timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "dns lookup failed"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "connection refused"
	}
	var certErr *tls.CertificateVerificationError
	var recordErr tls.RecordHeaderError
	var alertErr tls.AlertError
	if errors.As(err, &certErr) || errors.As(err, &recordErr) || errors.As(err, &alertErr) {
		return "tls handshake failed"
	}
	return "request failed"
}

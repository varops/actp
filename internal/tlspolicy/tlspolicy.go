// Package tlspolicy is the TLS key exchange policy, ACROPOLIS_TLS_KEX, for
// the Go server and the Go clients, the same setting and values as the Rust
// build (actp_proto::tls):
//
//   - pq-only (the default; ACTP controls both ends of every hop): the
//     hybrid post-quantum X25519MLKEM768 only, over TLS 1.3 only.
//   - prefer-pq: Go's defaults, which offer X25519MLKEM768 first and keep
//     the classical key exchanges and TLS 1.2 as fallback.
//
// Any other value refuses to start. Third-party downloads (cloudflared from
// GitHub, which has no post-quantum key exchange) keep Go's defaults: they
// are not ACTP hops.
package tlspolicy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
)

// Setting is the environment variable that picks the policy.
const Setting = "ACROPOLIS_TLS_KEX"

// Policy is a key exchange policy.
type Policy string

const (
	// PQOnly allows X25519MLKEM768 only, over TLS 1.3 only.
	PQOnly Policy = "pq-only"
	// PreferPQ leaves Go's defaults: X25519MLKEM768 first, classical fallback.
	PreferPQ Policy = "prefer-pq"
	// Default is the policy when the setting is unset or empty.
	Default = PQOnly
)

// Parse reads the setting's value; empty is the default, anything unknown is
// an error naming the setting and the allowed values (never the default).
func Parse(v string) (Policy, error) {
	switch Policy(v) {
	case "":
		return Default, nil
	case PQOnly, PreferPQ:
		return Policy(v), nil
	}
	return "", fmt.Errorf("%s=%q is not a known value: use pq-only (the default) or prefer-pq", Setting, v)
}

var current = sync.OnceValues(func() (Policy, error) { return Parse(os.Getenv(Setting)) })

// Current is the process's policy, read from the environment once.
func Current() (Policy, error) { return current() }

// must is the current policy; main refuses to start on an unknown value
// before any TLS is set up, so a failure here is a bug.
func must() Policy {
	p, err := Current()
	if err != nil {
		panic(err)
	}
	return p
}

// Apply sets c's key exchange and minimum version for p and returns c: for
// pq-only, CurvePreferences [X25519MLKEM768] and TLS 1.3 at least; for
// prefer-pq, nothing (Go's defaults).
func (p Policy) Apply(c *tls.Config) *tls.Config {
	if c == nil {
		c = &tls.Config{}
	}
	if p == PQOnly {
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		c.MinVersion = tls.VersionTLS13
	}
	return c
}

// ServerConfig is the TLS configuration for the server under the current
// policy: nil for prefer-pq, so nothing changes. Under pq-only, a client
// without X25519MLKEM768 or TLS 1.3 fails the handshake and log says why,
// naming the setting.
func ServerConfig(log *slog.Logger) *tls.Config {
	return ServerConfigFor(must(), log)
}

// ServerConfigFor is [ServerConfig] under p.
func ServerConfigFor(p Policy, log *slog.Logger) *tls.Config {
	if p != PQOnly {
		return nil
	}
	c := p.Apply(nil)
	c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		why := ""
		switch {
		case !slices.Contains(hello.SupportedVersions, tls.VersionTLS13):
			why = "peer offered no TLS 1.3"
		case !slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768):
			why = "peer offered no post-quantum key exchange"
		}
		if why != "" && log != nil && hello.Conn != nil {
			log.Warn("TLS handshake refused: "+why, "remote", hello.Conn.RemoteAddr().String(),
				"setting", Setting+"=pq-only", "fix", "if this client, or TLS inspection on the network, cannot do X25519MLKEM768 over TLS 1.3, set "+Setting+"=prefer-pq")
		}
		// Nil: the handshake goes on with c and fails on its own, with the
		// usual alert, so the client's error stays the standard one.
		return nil, nil
	}
	return c
}

// Transport is http.DefaultTransport with the current policy applied, for
// clients of actp servers.
func Transport() *http.Transport {
	return TransportFor(must())
}

// TransportFor is http.DefaultTransport with p applied.
func TransportFor(p Policy) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	if p == PQOnly {
		t.TLSClientConfig = p.Apply(t.TLSClientConfig)
	}
	return t
}

// Client is the shared http.Client over Transport.
func Client() *http.Client { return client() }

var client = sync.OnceValue(func() *http.Client { return &http.Client{Transport: Transport()} })

// IsLoopbackHost reports whether host (a name, or an address with or
// without brackets) is loopback: localhost, 127.0.0.0/8 or ::1.
func IsLoopbackHost(host string) bool {
	h := strings.Trim(host, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// CheckURL is [Policy.CheckURL] under the current policy.
func CheckURL(raw string) (warning string, err error) {
	p, err := Current()
	if err != nil {
		return "", err
	}
	return p.CheckURL(raw)
}

// CheckURL says whether a configured URL may be used under p. A plain
// http:// or ws:// URL to a host that is not loopback is refused under
// pq-only (the error names the setting and the URL) and allowed with a
// warning under prefer-pq. Anything else passes: TLS URLs follow the key
// exchange policy, and loopback never leaves the machine.
func (p Policy) CheckURL(raw string) (warning string, err error) {
	u, perr := url.Parse(raw)
	if perr != nil {
		return "", nil // not a URL: whatever uses it says so
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "ws":
	default:
		return "", nil
	}
	if IsLoopbackHost(u.Hostname()) {
		return "", nil
	}
	u.User = nil
	if p == PQOnly {
		return "", fmt.Errorf("%s=pq-only refuses %s: plain HTTP to a host that is not loopback has no key exchange at all; use https:// (or wss://), or set %s=prefer-pq", Setting, u, Setting)
	}
	return u.String() + " is plain HTTP to a host that is not loopback: nothing on it is encrypted", nil
}

// Explain adds the setting to err when it is a handshake that failed
// because the peer has no post-quantum key exchange (or no TLS 1.3) under
// pq-only; other errors come back unchanged.
func Explain(err error) error {
	p, perr := Current()
	if perr != nil {
		return err
	}
	return p.Explain(err)
}

// Explain is [Explain] under p.
func (p Policy) Explain(err error) error {
	if err == nil || p != PQOnly {
		return err
	}
	if !kexFailure(err) {
		return err
	}
	return &hintError{err}
}

type hintError struct{ err error }

func (e *hintError) Error() string {
	return e.err.Error() + ": the peer has no post-quantum key exchange, most likely (" + Setting +
		"=pq-only accepts only X25519MLKEM768 over TLS 1.3; if this peer, or TLS inspection on the network, cannot do that, set " +
		Setting + "=prefer-pq)"
}

func (e *hintError) Unwrap() error { return e.err }

// kexFailure reports whether err is what a pq-only handshake gets from a
// peer without X25519MLKEM768 or TLS 1.3: the peer's handshake_failure,
// protocol_version or insufficient_security alert, or (as the server) no
// key exchange or version in common.
func kexFailure(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "remote error" && op.Err != nil {
		switch op.Err.Error() {
		case "tls: handshake failure", "tls: protocol version not supported", "tls: insufficient security level":
			return true
		}
	}
	msg := err.Error()
	return strings.Contains(msg, "tls: no key exchanges supported by both client and server") ||
		strings.Contains(msg, "tls: client offered only unsupported versions")
}

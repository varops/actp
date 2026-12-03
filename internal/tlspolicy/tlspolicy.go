// Package tlspolicy is the TLS key exchange policy, ACROPOLIS_TLS_KEX, for
// the Go server and the Go clients, the same setting and values as the Rust
// build (actp_proto::tls):
//
//   - pq-only: the hybrid post-quantum X25519MLKEM768 only, over TLS 1.3
//     only.
//   - prefer-pq: Go's defaults, which offer X25519MLKEM768 first and keep
//     the classical key exchanges and TLS 1.2 as fallback.
//
// Set, it applies to every hop. Unset (or empty), each hop gets its own
// default, as in the Rust build: pq-only only where ACTP is at both ends
// (relay mode, which the Go build does not have), prefer-pq at the edge.
// Every Go hop is an edge hop: the server's own listener (health checks,
// admin curl, a customer's TLS proxy in front of it) and the clients of
// servers named by URL. So unset means prefer-pq here, and ACTP clients
// still get X25519MLKEM768 because they offer it first.
//
// Any other value refuses to start, as does pq-only with
// GODEBUG=tlsmlkem=0 (which removes X25519MLKEM768). Third-party downloads
// (cloudflared from GitHub, which has no post-quantum key exchange) keep
// Go's defaults: they are not ACTP hops.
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
	"time"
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
	// EdgeDefault is the policy of the Go build's hops, all edge hops, while
	// the setting is unset.
	EdgeDefault = PreferPQ
)

// Parse reads the setting's value: "" when it is unset or empty (each hop
// then has its own default). Anything unknown is an error naming the
// setting and the allowed values, never read as a default.
func Parse(v string) (Policy, error) {
	switch Policy(v) {
	case "", PQOnly, PreferPQ:
		return Policy(v), nil
	}
	return "", errors.New(unknown(v))
}

// unknown is the refusal of an unknown value, worded exactly as the Rust
// build words it: the value is quoted only when it is plain printable
// ASCII without quotes or backslashes (at most 64 characters), so both
// builds print the same bytes.
func unknown(v string) string {
	const fix = "use pq-only or prefer-pq, or leave it unset"
	plain := len(v) <= 64
	for i := 0; i < len(v) && plain; i++ {
		b := v[i]
		plain = b >= 0x20 && b < 0x7f && b != '"' && b != '\\'
	}
	if plain {
		return Setting + "=\"" + v + "\" is not a known value: " + fix
	}
	return Setting + " holds an unknown value: " + fix
}

// GODEBUGDisablesMLKEM reports whether a GODEBUG value turns off
// X25519MLKEM768 (tlsmlkem=0; the last setting of a key wins, as in Go).
func GODEBUGDisablesMLKEM(godebug string) bool {
	off := false
	for _, kv := range strings.Split(godebug, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok && k == "tlsmlkem" {
			off = v == "0"
		}
	}
	return off
}

// effective is the policy of a Go hop under the setting set and a GODEBUG
// value, or why the process must not start.
func effective(set, godebug string) (Policy, error) {
	p, err := Parse(set)
	if err != nil {
		return "", err
	}
	if p == "" {
		return EdgeDefault, nil
	}
	if p == PQOnly && GODEBUGDisablesMLKEM(godebug) {
		return "", errors.New(Setting + "=pq-only needs X25519MLKEM768, which GODEBUG=tlsmlkem=0 turns off: remove tlsmlkem=0 from GODEBUG, or set " + Setting + "=prefer-pq")
	}
	return p, nil
}

var current = sync.OnceValues(func() (Policy, error) {
	return effective(os.Getenv(Setting), os.Getenv("GODEBUG"))
})

// Current is the policy of the process's hops: the setting when it is set,
// prefer-pq otherwise. Read from the environment once.
func Current() (Policy, error) { return current() }

// IsSet reports whether the setting is set (not empty).
func IsSet() bool { return os.Getenv(Setting) != "" }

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
	warned := newLimiter(time.Minute, time.Now)
	c.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		why := ""
		switch {
		case !slices.Contains(hello.SupportedVersions, tls.VersionTLS13):
			why = "peer offered no TLS 1.3"
		case !slices.Contains(hello.SupportedCurves, tls.X25519MLKEM768):
			why = "peer offered no post-quantum key exchange"
		}
		if why != "" && log != nil && hello.Conn != nil {
			// Once a minute per client address: a scanner or a misconfigured
			// client must not flood the log. The count says what was held back.
			ip := hello.Conn.RemoteAddr().String()
			if h, _, err := net.SplitHostPort(ip); err == nil {
				ip = h
			}
			if ok, held := warned.allow(ip); ok {
				log.Warn("TLS handshake refused: "+why, "remote", hello.Conn.RemoteAddr().String(),
					"setting", Setting+"=pq-only", "fix", "if this client, or TLS inspection on the network, cannot do X25519MLKEM768 over TLS 1.3, set "+Setting+"=prefer-pq",
					"held_back", held)
			}
		}
		// Nil: the handshake goes on with c and fails on its own, with the
		// usual alert, so the client's error stays the standard one.
		return nil, nil
	}
	return c
}

// limiter lets one event through per key per period and counts the ones
// it holds back, reporting them with the next one let through.
type limiter struct {
	mu     sync.Mutex
	period time.Duration
	now    func() time.Time
	last   map[string]time.Time
	held   map[string]int
}

func newLimiter(period time.Duration, now func() time.Time) *limiter {
	return &limiter{period: period, now: now, last: map[string]time.Time{}, held: map[string]int{}}
}

// allow reports whether an event for key may be logged now, and how many
// were held back for it since the last one.
func (l *limiter) allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	t := l.now()
	if last, ok := l.last[key]; ok && t.Sub(last) < l.period {
		l.held[key]++
		return false, 0
	}
	// Forget quiet keys so the maps stay small.
	if len(l.last) > 4096 {
		for k, v := range l.last {
			if t.Sub(v) >= l.period {
				delete(l.last, k)
				delete(l.held, k)
			}
		}
	}
	held := l.held[key]
	delete(l.held, key)
	l.last[key] = t
	return true, held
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

// Client is the shared http.Client over Transport, for clients of actp
// servers. It follows redirects only where [Policy.CheckRedirect] allows.
func Client() *http.Client { return client() }

var client = sync.OnceValue(func() *http.Client { return ClientFor(must()) })

// ClientFor is [Client] under p.
func ClientFor(p Policy) *http.Client {
	return &http.Client{Transport: TransportFor(p), CheckRedirect: p.CheckRedirect}
}

// CheckRedirect refuses a redirect that would leave TLS: from https:// to
// http:// always (the request carries the bearer token, which would cross
// the network in the clear), and to any URL [Policy.CheckURL] refuses. It
// stops after 10 redirects, as Go's default does. coder/websocket rewrites
// ws:// and wss:// to http:// and https:// before this is called.
func (p Policy) CheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		u := *req.URL
		u.User = nil
		return fmt.Errorf("refusing a redirect from https to %s: it would send the credentials without TLS", u.Redacted())
	}
	if _, err := p.CheckURL(req.URL.String()); err != nil {
		return err
	}
	return nil
}

// IsLoopbackHost reports whether host (a name, or an address with or
// without brackets) is loopback: localhost, 127.0.0.0/8 or ::1. An IPv6
// literal counts only as ::1, so ::ffff:127.0.0.1 is not loopback, as in
// the Rust build.
func IsLoopbackHost(host string) bool {
	h := strings.Trim(host, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	if strings.Contains(h, ":") {
		return ip.Equal(net.IPv6loopback) && ip.To4() == nil
	}
	return ip.IsLoopback()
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
		// Not the URL itself: it may hold a password.
		var ue *url.Error
		if errors.As(perr, &ue) {
			perr = ue.Err
		}
		return "", fmt.Errorf("a server URL cannot be read: %v", perr)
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
	if strings.Contains(e.err.Error(), "no supported elliptic curves") {
		return e.err.Error() + ": this process has no key exchange left (" + Setting +
			"=pq-only allows only X25519MLKEM768; GODEBUG=tlsmlkem=0 turns it off: remove that from GODEBUG, or set " + Setting + "=prefer-pq)"
	}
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
		strings.Contains(msg, "no supported elliptic curves") ||
		strings.Contains(msg, "tls: client offered only unsupported versions")
}

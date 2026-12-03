package tlspolicy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestParse(t *testing.T) {
	for v, want := range map[string]Policy{"": "", "pq-only": PQOnly, "prefer-pq": PreferPQ} {
		got, err := Parse(v)
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", v, got, err, want)
		}
	}
	for _, v := range []string{"PQ-ONLY", "pq_only", "classical", " pq-only", "off"} {
		_, err := Parse(v)
		want := Setting + `="` + v + `" is not a known value: use pq-only or prefer-pq, or leave it unset`
		if err == nil || err.Error() != want {
			t.Errorf("Parse(%q): %v", v, err)
		}
	}
	// Not quoted when quoting could differ between the builds.
	for _, v := range []string{`pq"only`, `p\q`, "péq", "a\tb", strings.Repeat("x", 65), "\xff"} {
		_, err := Parse(v)
		want := Setting + " holds an unknown value: use pq-only or prefer-pq, or leave it unset"
		if err == nil || err.Error() != want {
			t.Errorf("Parse(%q): %v", v, err)
		}
	}
}

func TestUnsetIsPQOnlyAndGODEBUGIsChecked(t *testing.T) {
	for _, c := range []struct {
		set, godebug string
		want         Policy
		bad          bool
	}{
		{"", "", PQOnly, false},
		{"", "tlsmlkem=0", "", true},
		{"prefer-pq", "tlsmlkem=0", PreferPQ, false},
		{"pq-only", "", PQOnly, false},
		{"pq-only", "tlsmlkem=1", PQOnly, false},
		{"pq-only", "http2client=0,tlsmlkem=0", "", true},
		{"pq-only", "tlsmlkem=0,tlsmlkem=1", PQOnly, false},
		{"bogus", "", "", true},
	} {
		got, err := effective(c.set, c.godebug)
		if got != c.want || (err != nil) != c.bad {
			t.Errorf("effective(%q, %q) = %q, %v", c.set, c.godebug, got, err)
		}
		if err != nil && c.set != "bogus" && (!strings.Contains(err.Error(), "GODEBUG=tlsmlkem=0") || !strings.Contains(err.Error(), Setting)) {
			t.Errorf("GODEBUG refusal: %v", err)
		}
	}
}

func TestDefaultIsPQOnly(t *testing.T) {
	if _, set := os.LookupEnv(Setting); set {
		t.Skip(Setting + " is set")
	}
	if p, err := Current(); p != PQOnly || err != nil {
		t.Fatalf("Current() = %q, %v", p, err)
	}
	if c := Transport().TLSClientConfig; !slices.Equal(c.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) || c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("Transport() TLS config = %+v", c)
	}
	if c := ServerConfig(nil); c == nil || c.MinVersion != tls.VersionTLS13 {
		t.Fatal("ServerConfig(nil) is not pq-only while the setting is unset")
	}
}

func TestApply(t *testing.T) {
	if c := TransportFor(PQOnly).TLSClientConfig; !slices.Equal(c.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) || c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("pq-only transport: %+v", c)
	}
	c := PQOnly.Apply(nil)
	if !slices.Equal(c.CurvePreferences, []tls.CurveID{tls.X25519MLKEM768}) || c.MinVersion != tls.VersionTLS13 {
		t.Fatalf("pq-only: %+v", c)
	}
	c = PreferPQ.Apply(&tls.Config{})
	if c.CurvePreferences != nil || c.MinVersion != 0 {
		t.Fatalf("prefer-pq changed the config: %+v", c)
	}
	if ServerConfigFor(PreferPQ, nil) != nil {
		t.Fatal("prefer-pq server config is not nil")
	}
	if c := TransportFor(PreferPQ).TLSClientConfig; c != nil && (c.CurvePreferences != nil || c.MinVersion != 0) {
		t.Fatalf("prefer-pq transport: %+v", c)
	}
}

// server starts a TLS server with cfg (certificates added) and returns its
// address and a pool trusting it.
func server(t *testing.T, cfg *tls.Config) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}))
	srv.TLS = cfg
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	return srv, pool
}

func dial(srv *httptest.Server, pool *x509.CertPool, p Policy) (tls.ConnectionState, error) {
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), p.Apply(&tls.Config{RootCAs: pool, ServerName: "example.com"}))
	if err != nil {
		return tls.ConnectionState{}, p.Explain(err)
	}
	defer c.Close()
	return c.ConnectionState(), nil
}

func TestClassicalServer(t *testing.T) {
	srv, pool := server(t, &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}})
	st, err := dial(srv, pool, PreferPQ)
	if err != nil || st.CurveID != tls.X25519 {
		t.Fatalf("prefer-pq: %v, %v", st.CurveID, err)
	}
	_, err = dial(srv, pool, PQOnly)
	if err == nil {
		t.Fatal("pq-only connected to a classical server")
	}
	if msg := err.Error(); !strings.Contains(msg, "no post-quantum key exchange") || !strings.Contains(msg, Setting+"=prefer-pq") {
		t.Fatalf("pq-only error: %s", msg)
	}
	var op *net.OpError
	if !errors.As(err, &op) {
		t.Fatalf("the hint hides the original error: %T", err)
	}
}

func TestTLS12OnlyServer(t *testing.T) {
	srv, pool := server(t, &tls.Config{MaxVersion: tls.VersionTLS12})
	if st, err := dial(srv, pool, PreferPQ); err != nil || st.Version != tls.VersionTLS12 {
		t.Fatalf("prefer-pq: %x, %v", st.Version, err)
	}
	_, err := dial(srv, pool, PQOnly)
	if err == nil || !strings.Contains(err.Error(), Setting) {
		t.Fatalf("pq-only: %v", err)
	}
}

func TestPostQuantumServer(t *testing.T) {
	for _, sp := range []Policy{PQOnly, PreferPQ} {
		cfg := ServerConfigFor(sp, nil)
		if cfg == nil {
			cfg = &tls.Config{}
		}
		srv, pool := server(t, cfg)
		for _, cp := range []Policy{PQOnly, PreferPQ} {
			st, err := dial(srv, pool, cp)
			if err != nil || st.CurveID != tls.X25519MLKEM768 || st.Version != tls.VersionTLS13 {
				t.Errorf("server %s, client %s: %v %x, %v", sp, cp, st.CurveID, st.Version, err)
			}
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestPQOnlyServerRefusesClassicalClient(t *testing.T) {
	var logs syncBuffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	srv, pool := server(t, ServerConfigFor(PQOnly, log))
	c, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{
		RootCAs: pool, ServerName: "example.com", CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	if err == nil {
		c.Close()
		t.Fatal("a classical client got through")
	}
	if got := logs.String(); !strings.Contains(got, "peer offered no post-quantum key exchange") || !strings.Contains(got, Setting+"=pq-only") {
		t.Fatalf("server log: %s", got)
	}
}

func TestHTTPClientAgainstPQOnlyServer(t *testing.T) {
	srv, _ := server(t, ServerConfigFor(PQOnly, nil))
	tr := srv.Client().Transport.(*http.Transport)
	PQOnly.Apply(tr.TLSClientConfig)
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("curve %v", resp.TLS.CurveID)
	}
}

func TestExplainLeavesOtherErrorsAlone(t *testing.T) {
	e := errors.New("connection refused")
	if PQOnly.Explain(e) != e {
		t.Fatal("wrapped an unrelated error")
	}
	if PQOnly.Explain(nil) != nil {
		t.Fatal("wrapped nil")
	}
}

func TestCheckURL(t *testing.T) {
	for _, u := range []string{"http://agents.example.com", "ws://10.0.0.5:7860/x", "HTTP://box:80", "http://user:secret@agents.example.com/path", "http://[2001:db8::1]:7860"} {
		_, err := PQOnly.CheckURL(u)
		if err == nil || !strings.Contains(err.Error(), Setting) || !strings.Contains(err.Error(), "prefer-pq") || strings.Contains(err.Error(), "secret") {
			t.Errorf("pq-only %s: %v", u, err)
		}
		w, err := PreferPQ.CheckURL(u)
		if err != nil || !strings.Contains(w, "plain HTTP") {
			t.Errorf("prefer-pq %s: %q, %v", u, w, err)
		}
	}
	// ::ffff:127.0.0.1 is not loopback, as in the Rust build.
	if _, err := PQOnly.CheckURL("http://[::ffff:127.0.0.1]:7860"); err == nil {
		t.Error("::ffff:127.0.0.1 taken as loopback")
	}
	// A URL that cannot be read is refused, without repeating it.
	for _, p := range []Policy{PQOnly, PreferPQ} {
		if _, err := p.CheckURL("http://user:secret@[::1"); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: unreadable URL: %v", p, err)
		}
	}
	for _, u := range []string{"http://localhost:7860", "http://127.0.0.1:7860", "ws://127.1.2.3/x", "http://[::1]:7860", "https://agents.example.com", "wss://relay.example.com"} {
		for _, p := range []Policy{PQOnly, PreferPQ} {
			if w, err := p.CheckURL(u); w != "" || err != nil {
				t.Errorf("%s %s: %q, %v", p, u, w, err)
			}
		}
	}
}

func TestRedirectsNeverLeaveTLS(t *testing.T) {
	var mu sync.Mutex
	var leaked []string
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		leaked = append(leaked, r.Header.Get("Authorization"))
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	defer plain.Close()
	srv, pool := server(t, &tls.Config{})
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL+r.URL.Path, http.StatusMovedPermanently)
	})
	for _, p := range []Policy{PQOnly, PreferPQ} {
		c := ClientFor(p)
		c.Transport.(*http.Transport).TLSClientConfig = p.Apply(&tls.Config{RootCAs: pool})
		req, _ := http.NewRequest("GET", srv.URL+"/api/v1/agents", nil)
		req.Header.Set("Authorization", "Bearer actp_secret")
		_, err := c.Do(req)
		if err == nil || !strings.Contains(err.Error(), "refusing a redirect from https") {
			t.Errorf("%s: %v", p, err)
		}
		// The WebSocket dial follows redirects through the same check.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _, err = websocket.Dial(ctx, "wss"+strings.TrimPrefix(srv.URL, "https")+"/v1/link", &websocket.DialOptions{
			HTTPClient: c, HTTPHeader: http.Header{"Authorization": {"Bearer actp_secret"}},
		})
		cancel()
		if err == nil || !strings.Contains(err.Error(), "refusing a redirect from https") {
			t.Errorf("%s websocket: %v", p, err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(leaked) != 0 {
		t.Fatalf("the plain server was reached: %q", leaked)
	}
	// Plain to plain off loopback: refused under pq-only by CheckURL.
	req, _ := http.NewRequest("GET", "http://agents.example.com/x", nil)
	via := []*http.Request{{URL: &url.URL{Scheme: "http", Host: "127.0.0.1"}}}
	if err := PQOnly.CheckRedirect(req, via); err == nil {
		t.Error("pq-only followed a redirect to plain HTTP off loopback")
	}
	if err := PreferPQ.CheckRedirect(req, via); err != nil {
		t.Errorf("prefer-pq: %v", err)
	}
	if err := PreferPQ.CheckRedirect(req, make([]*http.Request, 10)); err == nil {
		t.Error("no redirect limit")
	}
}

func TestRefusalWarningsAreRateLimited(t *testing.T) {
	now := time.Unix(1000, 0)
	l := newLimiter(time.Minute, func() time.Time { return now })
	if ok, held := l.allow("10.0.0.1"); !ok || held != 0 {
		t.Fatal("first warning held back")
	}
	for i := 0; i < 5; i++ {
		if ok, _ := l.allow("10.0.0.1"); ok {
			t.Fatal("warned twice within a minute")
		}
	}
	if ok, _ := l.allow("10.0.0.2"); !ok {
		t.Fatal("another address held back")
	}
	now = now.Add(time.Minute)
	if ok, held := l.allow("10.0.0.1"); !ok || held != 5 {
		t.Fatalf("after a minute: %v, %d held", ok, held)
	}
}

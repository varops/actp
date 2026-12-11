package mcp

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/varops/actp/internal/tlspolicy"
)

// webhook is where a task pings when it ends or starts waiting (docs/mcp.md
// section 6). The ping carries only the event and the task id.
type webhook struct {
	url    string
	secret string
}

// webhookDelays are the waits before each try: the first try and 5 retries.
var webhookDelays = []time.Duration{0, 10 * time.Second, 30 * time.Second, time.Minute, 3 * time.Minute, 5 * time.Minute}

// checkWebhook validates a webhook URL before a task starts. The address is
// checked again when the ping is sent.
func checkWebhook(raw string, hosts []string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("webhook url is not a valid URL")
	}
	if u.Scheme != "https" {
		return errors.New("webhook url must use https")
	}
	if u.User != nil {
		return errors.New("webhook url must not carry a user name or password")
	}
	host := strings.ToLower(u.Hostname())
	if len(hosts) > 0 {
		ok := false
		for _, h := range hosts {
			if strings.EqualFold(h, host) {
				ok = true
			}
		}
		if !ok {
			return fmt.Errorf("webhook host %s is not in mcp.webhook_hosts", host)
		}
	}
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && !allowPrivate && !publicAddr(ip) {
		return errors.New("webhook url must point at a public address")
	}
	return nil
}

// blocked are ranges no webhook may reach, on top of what netip already
// classifies as private, loopback, link-local or multicast.
var blocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 can reach private IPv4
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"), // 6to4 embeds IPv4
}

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() || ip.IsMulticast() {
		return false
	}
	for _, p := range blocked {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// webhookClient dials only public addresses, checked after DNS resolution on
// every connection, never follows redirects, and never uses a proxy (the
// proxy's address is not the one we would be checking).
func webhookClient(allowPrivate bool) *http.Client {
	t := tlspolicy.Transport()
	t.Proxy = nil
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range addrs {
			if allowPrivate || publicAddr(ip) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			}
		}
		return nil, fmt.Errorf("webhook host %s has no public address", host)
	}
	return &http.Client{
		Transport:     t,
		Timeout:       15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// sign is the X-Actp-Signature value: HMAC-SHA256 of "<timestamp>.<body>".
func sign(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// ping sends one event, with retries, in the background.
func (h *webhook) ping(ctx context.Context, client *http.Client, delays []time.Duration, log *slog.Logger, event, taskID string) {
	body, _ := json.Marshal(map[string]string{"event": event, "task_id": taskID})
	go func() {
		for i, d := range delays {
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return
			}
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.url, bytes.NewReader(body))
			if err != nil {
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("User-Agent", "actp")
			req.Header.Set("X-Actp-Timestamp", ts)
			if h.secret != "" {
				req.Header.Set("X-Actp-Signature", sign(h.secret, ts, body))
			}
			resp, err := client.Do(req)
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					log.Debug("webhook delivered", "task", taskID, "event", event)
					return
				}
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			log.Warn("webhook failed", "task", taskID, "event", event, "try", i+1, "err", err)
		}
	}()
}

package scanguard

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// okBackend answers 200 for everything except /missing/*, which 404s, and /login,
// which 401s — enough to drive the response-status detectors.
func okBackend() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		switch {
		case strings.HasPrefix(req.URL.Path, "/missing/"):
			rw.WriteHeader(http.StatusNotFound)
		case req.URL.Path == "/login":
			rw.WriteHeader(http.StatusUnauthorized)
		default:
			rw.Header().Set("X-Backend", "reached")
			_, _ = rw.Write([]byte("ok"))
		}
	})
}

func build(t *testing.T, mutate func(*Config)) http.Handler {
	t.Helper()
	// A clean instance every time, so the suite survives -count=2: runtime
	// state is a process-global registry keyed by the name.
	resetRuntime(t.Name())
	t.Cleanup(func() { resetRuntime(t.Name()) })
	cfg := CreateConfig()
	// Every test gets its own instance name, because runtime state is a
	// process-global registry keyed by exactly that.
	cfg.InstanceName = t.Name()
	if mutate != nil {
		mutate(cfg)
	}
	h, err := New(context.Background(), okBackend(), cfg, "scanguard@test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h
}

func send(h http.Handler, method, target, remote string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remote
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestSignatureProbeIsBlockedAndSourceBanned(t *testing.T) {
	h := build(t, nil)

	if got := send(h, "GET", "/wp-login.php", "203.0.113.1:1", nil).Code; got != 403 {
		t.Fatalf("probe returned %d, want 403", got)
	}
	if got := send(h, "GET", "/", "203.0.113.1:1", nil).Code; got != 403 {
		t.Fatalf("the banned source returned %d on an innocent path, want 403", got)
	}
	if got := send(h, "GET", "/", "203.0.113.2:1", nil).Code; got != 200 {
		t.Fatalf("an unrelated source returned %d, want 200", got)
	}
}

func TestDryRunDetectsButNeverBlocks(t *testing.T) {
	h := build(t, func(c *Config) { c.DryRun = true })

	rec := send(h, "GET", "/wp-login.php", "203.0.113.3:1", nil)
	if rec.Code == 403 {
		t.Fatal("dry run must never block")
	}
	if rec.Header().Get("X-Backend") != "reached" {
		t.Error("dry run must still forward the request to the backend")
	}
	// A subsequent request must also pass: nothing was written to the ban list.
	if got := send(h, "GET", "/", "203.0.113.3:1", nil).Code; got != 200 {
		t.Fatalf("dry run recorded a real ban, got %d", got)
	}
}

func TestRejectStatusIsConfigurable(t *testing.T) {
	h := build(t, func(c *Config) { c.Enforcement.RejectStatus = 404 })

	if got := send(h, "GET", "/wp-login.php", "203.0.113.4:1", nil).Code; got != 404 {
		t.Fatalf("got %d, want the configured 404 (which hides the middleware)", got)
	}
}

func TestDisabledAndKillSwitch(t *testing.T) {
	h := build(t, func(c *Config) { c.Enabled = false })
	if got := send(h, "GET", "/wp-login.php", "203.0.113.5:1", nil).Code; got != 200 {
		t.Fatalf("a disabled middleware returned %d, want a pass-through", got)
	}

	t.Setenv(disableEnv, "1")
	h = build(t, nil)
	if got := send(h, "GET", "/wp-login.php", "203.0.113.6:1", nil).Code; got != 200 {
		t.Fatalf("the kill switch returned %d, want a pass-through", got)
	}
}

func TestResponseStatusDetectorBansOneRequestLate(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.Signatures.Enabled = false
		c.Detectors.BadPaths.Capacity = 3
		c.Detectors.BadPaths.Leak = "60s"
		c.Detectors.BadPaths.Statuses = []int{404}
	})

	// The third distinct 404 trips the bucket, but that response is already on its
	// way to the client: enforcement necessarily starts with the NEXT request.
	for i := 0; i < 3; i++ {
		send(h, "GET", fmt.Sprintf("/missing/%d", i), "203.0.113.7:1", nil)
	}
	if got := send(h, "GET", "/", "203.0.113.7:1", nil).Code; got != 403 {
		t.Fatalf("got %d after a 404 flood, want 403", got)
	}
}

// The wrapper must not be applied to protocol upgrades, or WebSocket handshakes
// lose access to http.Hijacker.
func TestUpgradeRequestsBypassTheWrapper(t *testing.T) {
	if !isUpgrade(request("1.2.3.4:1", map[string]string{"Upgrade": "websocket"})) {
		t.Error("an Upgrade header must be detected")
	}
	if !isUpgrade(request("1.2.3.4:1", map[string]string{"Connection": "keep-alive, Upgrade"})) {
		t.Error("Upgrade inside a Connection header must be detected")
	}
	if isUpgrade(request("1.2.3.4:1", nil)) {
		t.Error("an ordinary request must not look like an upgrade")
	}
}

// fullWriter implements everything a real Traefik ResponseWriter does, so the
// wrapper's delegation can be checked.
type fullWriter struct {
	*httptest.ResponseRecorder
	flushed  bool
	hijacked bool
	readFrom bool
}

func (w *fullWriter) Flush() { w.flushed = true }

func (w *fullWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	w.hijacked = true
	return nil, nil, nil
}

func (w *fullWriter) ReadFrom(r io.Reader) (int64, error) {
	w.readFrom = true
	return io.Copy(w.ResponseRecorder, r)
}

// This is the single most important regression test in the package. A wrapper
// that drops these interfaces silently breaks WebSockets, Server-Sent Events and
// gRPC streaming on every route the middleware touches — traefik#10269 — and the
// failure surfaces weeks later as "the chat app stopped working".
func TestResponseObserverPreservesStreamingInterfaces(t *testing.T) {
	inner := &fullWriter{ResponseRecorder: httptest.NewRecorder()}
	obs := newResponseObserver(inner, "test")

	if _, ok := interface{}(obs).(http.Flusher); !ok {
		t.Fatal("the wrapper does not implement http.Flusher")
	}
	if _, ok := interface{}(obs).(http.Hijacker); !ok {
		t.Fatal("the wrapper does not implement http.Hijacker")
	}
	if _, ok := interface{}(obs).(io.ReaderFrom); !ok {
		t.Fatal("the wrapper does not implement io.ReaderFrom")
	}

	obs.Flush()
	if !inner.flushed {
		t.Error("Flush was not forwarded to the underlying writer")
	}
	if _, _, err := obs.Hijack(); err != nil {
		t.Errorf("Hijack was not forwarded: %v", err)
	}
	if !inner.hijacked {
		t.Error("Hijack did not reach the underlying writer")
	}
	if _, err := obs.ReadFrom(strings.NewReader("body")); err != nil {
		t.Errorf("ReadFrom: %v", err)
	}
	if !inner.readFrom {
		t.Error("ReadFrom did not reach the underlying writer, losing the sendfile path")
	}
	if obs.Unwrap() != http.ResponseWriter(inner) {
		t.Error("Unwrap must expose the original writer")
	}
}

func TestResponseObserverCapturesStatus(t *testing.T) {
	rec := httptest.NewRecorder()
	obs := newResponseObserver(rec, "test")
	obs.WriteHeader(404)
	obs.WriteHeader(500) // a second call must not overwrite the first
	if obs.status != 404 {
		t.Errorf("status = %d, want 404", obs.status)
	}

	rec = httptest.NewRecorder()
	obs = newResponseObserver(rec, "test")
	_, _ = obs.Write([]byte("implicit 200"))
	if obs.status != 200 {
		t.Errorf("an implicit write must record 200, got %d", obs.status)
	}

	// A 1xx is interim: Go's server forwards it and still takes the final status,
	// and httputil.ReverseProxy relays every 1xx a backend sends. Latching it
	// made a backend that sends "103 Early Hints" invisible to badPaths and
	// bruteForce on that route. 101 is final and is recorded.
	rec = httptest.NewRecorder()
	obs = newResponseObserver(rec, "test")
	obs.WriteHeader(http.StatusEarlyHints)
	obs.WriteHeader(404)
	if obs.status != 404 {
		t.Errorf("after 103 then 404 the observer holds %d, want 404", obs.status)
	}
	rec = httptest.NewRecorder()
	obs = newResponseObserver(rec, "test")
	obs.WriteHeader(http.StatusSwitchingProtocols)
	if obs.status != 101 {
		t.Errorf("101 is final but was not recorded: %d", obs.status)
	}
}

// The handler-level consequence of the 1xx latch: a route whose backend sends
// Early Hints before every answer used to be a route the response detectors
// could not see.
func TestEarlyHintsDoNotBlindTheResponseDetectors(t *testing.T) {
	cfg := CreateConfig()
	cfg.InstanceName = t.Name()
	cfg.Detectors.Signatures.Enabled = false
	cfg.Detectors.BadPaths.Capacity = 3
	cfg.Detectors.BadPaths.Leak = "60s"
	cfg.Detectors.BadPaths.Statuses = []int{404}
	hinting := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Add("Link", "</app.css>; rel=preload; as=style")
		rw.WriteHeader(http.StatusEarlyHints)
		if strings.HasPrefix(req.URL.Path, "/missing/") {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = rw.Write([]byte("ok"))
	})
	h, err := New(context.Background(), hinting, cfg, "scanguard@test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for i := 0; i < 3; i++ {
		send(h, "GET", fmt.Sprintf("/missing/%d", i), "203.0.113.180:1", nil)
	}
	if got := send(h, "GET", "/", "203.0.113.180:1", nil).Code; got != 403 {
		t.Fatalf("got %d after three 404s behind a 103, want 403", got)
	}
}

func TestAllowlistedSourceSurvivesAnObviousProbe(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Allowlist.CIDRs = []string{"203.0.113.0/24"}
	})

	if got := send(h, "GET", "/wp-login.php", "203.0.113.8:1", nil).Code; got != 200 {
		t.Fatalf("an allowlisted source got %d, want 200", got)
	}
}

func TestAdminSurface(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.Admin.Enabled = true
		c.Admin.Token = token
	})

	auth := map[string]string{"X-Scanguard-Token": token}

	if got := send(h, "GET", "/__scanguard/api/health", "203.0.113.9:1", nil).Code; got != 401 {
		t.Errorf("unauthenticated request got %d, want 401", got)
	}
	if got := send(h, "GET", "/__scanguard/api/health", "203.0.113.9:1",
		map[string]string{"X-Scanguard-Token": "wrong-token-0123456"}).Code; got != 401 {
		t.Errorf("a wrong token got %d, want 401", got)
	}
	if got := send(h, "GET", "/__scanguard/api/health", "203.0.113.9:1", auth).Code; got != 200 {
		t.Errorf("the correct token got %d, want 200", got)
	}
	if got := send(h, "GET", "/__scanguard/api/state", "203.0.113.9:1", auth).Code; got != 200 {
		t.Errorf("state endpoint got %d, want 200", got)
	}

	// Bearer credentials are accepted as an alternative to the custom header.
	if got := send(h, "GET", "/__scanguard/api/health", "203.0.113.9:1",
		map[string]string{"Authorization": "Bearer " + token}).Code; got != 200 {
		t.Errorf("a bearer token got %d, want 200", got)
	}

	// Mutations need the custom action header, which no cross-origin form can set.
	if got := send(h, "DELETE", "/__scanguard/api/bans?key=1.2.3.4", "203.0.113.9:1", auth).Code; got != 403 {
		t.Errorf("a mutation without the action header got %d, want 403", got)
	}

	withAction := map[string]string{"X-Scanguard-Token": token, "X-Scanguard-Action": "1"}
	if got := send(h, "DELETE", "/__scanguard/api/bans?key=1.2.3.4", "203.0.113.9:1", withAction).Code; got != 200 {
		t.Errorf("a mutation with the action header got %d, want 200", got)
	}

	// The console page and its assets must be non-empty. An empty body here is
	// exactly how //go:embed fails under Yaegi.
	for _, path := range []string{"/__scanguard/", "/__scanguard/app.css", "/__scanguard/app.js"} {
		rec := send(h, "GET", path, "203.0.113.9:1", auth)
		if rec.Code != 200 || rec.Body.Len() < 1000 {
			t.Errorf("%s returned %d with %d bytes", path, rec.Code, rec.Body.Len())
		}
	}

	// Secrets must never appear in what the console is served.
	state := send(h, "GET", "/__scanguard/api/state", "203.0.113.9:1", auth).Body.String()
	if strings.Contains(state, token) {
		t.Error("the admin token leaked into the state response")
	}
}

// Every exemption branch must name itself. "1 exempt" with no way to ask which
// rule produced it is indistinguishable from an allowlist entry quietly exempting
// far more than intended.
func TestExemptReportsWhichRuleMatched(t *testing.T) {
	cfg := CreateConfig()
	cfg.InstanceName = t.Name()
	cfg.Allowlist.CIDRs = []string{"10.1.0.0/16"}
	cfg.Allowlist.Paths = []string{"^/health$"}
	cfg.Allowlist.UserAgents = []string{"uptime-robot"}
	cfg.ClientIP.TrustedProxies = []string{"10.2.0.0/16"}
	cfg.ClientIP.Header = "Cf-Connecting-Ip"
	s, err := cfg.parse()
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	mk := func(remote, path, ua string, hdr map[string]string) (*http.Request, resolution) {
		req := httptest.NewRequest("GET", path, nil)
		req.RemoteAddr = remote
		if ua != "" {
			req.Header.Set("User-Agent", ua)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		return req, s.resolve(req)
	}

	for _, tc := range []struct {
		name, remote, path, ua, want string
		hdr                          map[string]string
	}{
		// A trusted peer whose forwarded header names a client that is ITSELF a
		// trusted proxy. This is the only way the trusted-proxy branch is reached:
		// the X-Forwarded-For walk skips trusted hops, so it can never resolve one.
		{name: "forwarded client is itself a proxy", remote: "10.2.0.5:1", path: "/",
			hdr: map[string]string{"Cf-Connecting-Ip": "10.2.0.9"}, want: exemptTrustedProxy},
		// A trusted peer with no forwarded header at all. resolve() marks this
		// unattributable rather than blaming the proxy, and exempt() must say so —
		// this is the shape of a Traefik forwardedHeaders misconfiguration, and the
		// console tally is where an operator would notice it.
		{name: "trusted peer, no forwarded header", remote: "10.2.0.5:1", path: "/",
			want: exemptUnattributable},
		{name: "allowlisted cidr", remote: "10.1.0.5:1", path: "/", want: exemptCIDR},
		{name: "allowlisted path", remote: "203.0.113.5:1", path: "/health", want: exemptPath},
		{name: "allowlisted ua", remote: "203.0.113.5:1", path: "/", ua: "uptime-robot/1.0",
			want: exemptUserAgent},
		// Both rules match: the SOURCE rule wins. ServeHTTP treats only the path
		// rule as "still subject to the ban list", so reporting the path here
		// refused a banned-but-allowlisted monitor on exactly the paths it
		// monitors.
		{name: "allowlisted ua on an allowlisted path", remote: "203.0.113.5:1", path: "/health",
			ua: "uptime-robot/1.0", want: exemptUserAgent},
		{name: "allowlisted cidr on an allowlisted path", remote: "10.1.0.5:1", path: "/health",
			want: exemptCIDR},
	} {
		req, res := mk(tc.remote, tc.path, tc.ua, tc.hdr)
		got, ok := s.exempt(req, res)
		if !ok {
			t.Errorf("%s: not exempt at all", tc.name)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: reason %q, want %q", tc.name, got, tc.want)
		}
	}

	req, res := mk("203.0.113.9:1", "/", "curl/8", nil)
	if reason, ok := s.exempt(req, res); ok {
		t.Errorf("an ordinary request was exempt with reason %q", reason)
	}

	// The crawler policy is a source rule too, so it beats the path rule in the
	// per-router check and forgives a ban on an allowlisted path like anywhere else.
	req, res = mk("203.0.113.9:1", "/health", crawlerUA()["User-Agent"], nil)
	if reason, _ := s.exemptFor(req, res, crawlersExempt); reason != exemptCrawler {
		t.Errorf("an exempt crawler on an allowlisted path was reported as %q, want %q", reason, exemptCrawler)
	}
}

// What the ordering above means for a request: a banned source whose user-agent
// is allowlisted is served on an allowlisted path as well, not refused there.
func TestAllowlistedUserAgentBypassesABanOnAnAllowlistedPath(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Allowlist.UserAgents = []string{"uptime-robot"}
		c.Allowlist.Paths = []string{"^/health$"}
	})
	if got := send(h, "GET", "/wp-login.php", "203.0.113.181:1", nil).Code; got != 403 {
		t.Fatalf("probe returned %d, want 403", got)
	}
	monitor := map[string]string{"User-Agent": "uptime-robot/2.0"}
	if got := send(h, "GET", "/", "203.0.113.181:1", monitor).Code; got != 200 {
		t.Fatalf("the allowlisted user-agent was refused on /, got %d", got)
	}
	if got := send(h, "GET", "/health", "203.0.113.181:1", monitor).Code; got != 200 {
		t.Errorf("the allowlisted user-agent was refused on the allowlisted path, got %d", got)
	}
	// Without the user-agent the ban still holds there: the path rule is not a
	// way around a ban (TestAllowlistedPathIsNotAWayAroundABan).
	if got := send(h, "GET", "/health", "203.0.113.181:1", nil).Code; got != 403 {
		t.Errorf("a banned source without the allowlisted user-agent got %d on the allowlisted path, want 403", got)
	}
}

// Traefik's StripPrefix and ReplacePath rewrite the same *http.Request in place,
// and [scanguard, strip-prefix] is an ordinary chain. The response detectors and
// the ban record used to read req.URL.Path after the backend had answered, so
// bruteForce.paths was matched against the stripped path and never fired, and
// the ban named a path the client never sent.
func TestResponseDetectorsSeeThePathTheClientSent(t *testing.T) {
	resetRuntime(t.Name())
	defer resetRuntime(t.Name())
	cfg := CreateConfig()
	cfg.InstanceName = t.Name()
	cfg.Detectors.Signatures.Enabled = false
	cfg.Detectors.BadPaths.Enabled = false
	cfg.Detectors.BruteForce = BruteForceConfig{Enabled: true, Capacity: 2, Window: "60s", Paths: []string{"^/app/login$"}}
	strip := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		// What Traefik's StripPrefix does: no request copy.
		req.URL.Path = strings.TrimPrefix(req.URL.Path, "/app")
		req.Host = "backend.internal"
		okBackend().ServeHTTP(rw, req)
	})
	h, err := New(context.Background(), strip, cfg, "scanguard@test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	rt := registry[t.Name()]

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest("POST", "http://shop.example.com/app/login", nil)
		req.RemoteAddr = "203.0.113.182:1"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Fatalf("login attempt %d returned %d, want the backend's 401", i+1, rec.Code)
		}
	}
	if got := send(h, "GET", "/app/", "203.0.113.182:1", nil).Code; got != 403 {
		t.Fatalf("got %d after two failed logins on a stripped route, want 403", got)
	}
	b, ok := rt.store().get(key("203.0.113.182/32"), time.Now())
	if !ok || b.LastPath != "/app/login" {
		t.Errorf("ban = %+v (found %v), want lastPath /app/login as the client sent it", b, ok)
	}
	for _, e := range rt.events.recent(0) {
		if e.Kind == eventBan && (e.Path != "/app/login" || e.Host != "shop.example.com") {
			t.Errorf("ban event names %s on %s, want /app/login on shop.example.com", e.Path, e.Host)
		}
	}
}

// counters.recent backs the tracked-sources drill-down. It must order by last
// seen, honour the cap, report the true total behind it, and never hand out a
// pointer into the table it no longer holds the lock for.
func TestCountersRecent(t *testing.T) {
	c := newCounters(100)
	base := time.Now()
	for i := 0; i < 5; i++ {
		key := netip.MustParsePrefix(fmt.Sprintf("203.0.113.%d/32", i))
		c.mu.Lock()
		st := c.getLocked(key, base.Add(time.Duration(i)*time.Minute))
		st.offences = i
		c.mu.Unlock()
	}

	got, total := c.recent(3)
	if total != 5 {
		t.Errorf("total = %d, want 5", total)
	}
	if len(got) != 3 {
		t.Fatalf("returned %d rows, want the cap of 3", len(got))
	}
	if got[0].Key != "203.0.113.4/32" {
		t.Errorf("first row %s, want the most recently seen 203.0.113.4/32", got[0].Key)
	}
	for i := 1; i < len(got); i++ {
		if got[i].LastSeen.After(got[i-1].LastSeen) {
			t.Errorf("row %d is newer than the row before it; not sorted newest-first", i)
		}
	}

	empty, total := newCounters(10).recent(50)
	if len(empty) != 0 || total != 0 {
		t.Errorf("an empty table returned %d rows / total %d, want 0 / 0", len(empty), total)
	}
}

// The drill-downs are served by the admin API, so they must sit behind the same
// authentication as everything else that reads state.
func TestSourcesEndpointRequiresAuth(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.Admin.Enabled = true
		c.Admin.Token = token
	})

	if got := send(h, "GET", "/__scanguard/api/sources", "203.0.113.31:1", nil).Code; got != 401 {
		t.Errorf("unauthenticated /api/sources returned %d, want 401", got)
	}
	rec := send(h, "GET", "/__scanguard/api/sources", "203.0.113.31:1",
		map[string]string{"X-Scanguard-Token": token})
	if rec.Code != 200 {
		t.Fatalf("authenticated /api/sources returned %d, want 200", rec.Code)
	}
	for _, want := range []string{"\"sources\"", "\"total\"", "\"truncated\""} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("response is missing %s: %s", want, truncate(rec.Body.String(), 200))
		}
	}
	if got := send(h, "POST", "/__scanguard/api/sources", "203.0.113.31:1",
		map[string]string{"X-Scanguard-Token": token}).Code; got != 405 {
		t.Errorf("POST /api/sources returned %d, want 405", got)
	}
}

// The console hides regions with el.hidden, which depends on the user-agent rule
// [hidden] { display: none }. Any author rule setting display on the same element
// silently defeats it — .gate sets display: grid, which left the login card on
// screen after unlock with the app rendered beneath it. The stylesheet must carry
// its own reset.
func TestStylesheetResetsHiddenElements(t *testing.T) {
	if !strings.Contains(appCSS, "[hidden]") {
		t.Fatal("appCSS has no [hidden] rule; el.hidden is defeated by any author display rule")
	}
	if !strings.Contains(appCSS, "[hidden] { display: none !important; }") {
		t.Error("the [hidden] reset must set display: none !important, or a class rule like .gate will win")
	}
	// It has to come before the rules it defends against, or an equal-specificity
	// later rule wins on source order.
	if strings.Index(appCSS, "[hidden]") > strings.Index(appCSS, ".gate {") {
		t.Error("the [hidden] reset must appear before .gate")
	}
}

// Editor-plugin FTP/SFTP credential files are swept as a set. Observed in the
// wild against a parked host: one source requested /.vscode/sftp.json and
// /sftp-config.json in the same second, and only the first was a signature, so
// the sweep went unflagged. Each path here is checked individually because
// covering half the family is the failure this guards against.
func TestSFTPCredentialSignaturesAreCovered(t *testing.T) {
	m, err := newMatcher(t.Name(), defaultSignatures)
	if err != nil {
		t.Fatalf("newMatcher: %v", err)
	}
	for _, path := range []string{
		"/.vscode/sftp.json",
		"/sftp-config.json",
		"/sftp-config-alt.json",
		"/sftp-config-alt1.json",
		"/.ftpconfig",
		"/.remote-sync.json",
		"/sitemanager.xml",
		"/recentservers.xml",
		"/ws_ftp.ini",
		"/WS_FTP.ini", // matching is case-insensitive
	} {
		if !m.match(path) {
			t.Errorf("%s is not matched by the default signatures", path)
		}
	}

	// The curation principle is that a default must be something a legitimate
	// client would never ask for. These neighbours must NOT match.
	for _, path := range []string{
		"/config.json",
		"/api/sftp-config",
		"/assets/sitemanager.js",
		"/manager.xml",
	} {
		if m.match(path) {
			t.Errorf("%s matched a default signature; too broad, this is where false positives come from", path)
		}
	}
}

// MobileIron CVE-2020-15505 is sent as /mifs/.;/services/LogService. Traefik's
// default sanitizePath drops the `.;` segment from both URL.Path and RequestURI,
// so behind it the plugin sees /mifs/services/LogService; with sanitizePath off
// it sees the raw form. Both must match.
func TestMobileIronSignatureMatchesBothForms(t *testing.T) {
	m, err := newMatcher(t.Name(), defaultSignatures)
	if err != nil {
		t.Fatalf("newMatcher: %v", err)
	}
	for _, path := range []string{"/mifs/.;/x", "/mifs/services/LogService"} {
		if !m.match(path) {
			t.Errorf("%s is not matched by the default signatures", path)
		}
	}
	for _, path := range []string{"/api/services/logs"} {
		if m.match(path) {
			t.Errorf("%s matched a default signature; too broad, this is where false positives come from", path)
		}
	}
}

// The same probe sent as /mifs/..;/services/LogService: Traefik's default
// sanitizePath resolves `..;` as a parent segment, so the plugin sees
// /services/LogService. Matched as the whole path only (owner decision
// 2026-11-28, false-positive risk accepted).
func TestMobileIronDotDotSemicolonFormMatchesOnlyTheWholePath(t *testing.T) {
	m, err := newMatcher(t.Name(), defaultSignatures)
	if err != nil {
		t.Fatalf("newMatcher: %v", err)
	}
	if !m.match("/services/LogService") {
		t.Error("/services/LogService is not matched by the default signatures")
	}
	for _, path := range []string{"/api/services/logservice", "/services/logservice/x", "/services"} {
		if m.match(path) {
			t.Errorf("%s matched a default signature; too broad, this is where false positives come from", path)
		}
	}
}

func TestJoomlaAndWebshellSignaturesAreCovered(t *testing.T) {
	m, err := newMatcher(t.Name(), defaultSignatures)
	if err != nil {
		t.Fatalf("newMatcher: %v", err)
	}
	for _, path := range []string{
		"/plugins/editors/jce/jce.xml",
		"/plugins/system/jcemediabox/jcemediabox.xml",
		"/components/com_banners/banners.xml",
		"/modules/mod_menu/mod_menu.xml",
		"/images/images/cache.php",
		"/uploads/2023/shell.php",
		"/img/x.PHP", // matching is case-insensitive
		"/server/php/UploadHandler.php",
	} {
		if !m.match(path) {
			t.Errorf("%s is not matched by the default signatures", path)
		}
	}

	// The curation principle is that a default must be something a legitimate
	// client would never ask for. These neighbours must NOT match.
	for _, path := range []string{
		"/plugins/editors/jce/js/editor.js", // a Joomla site serves its own assets
		"/components/com_banners/banners.css",
		"/modules/mod_menu/tmpl/default.php",
		"/sitemap.xml",
		"/images/logo.png",
		"/uploads/report.pdf",
		"/server/php/index.php", // the library's real upload endpoint
	} {
		if m.match(path) {
			t.Errorf("%s matched a default signature; too broad, this is where false positives come from", path)
		}
	}
}

func TestWordPressBatchEndpointIsCoveredWithoutTheRESTFallback(t *testing.T) {
	m, err := newMatcher(t.Name(), defaultPayloadPatterns)
	if err != nil {
		t.Fatalf("newMatcher: %v", err)
	}
	for _, query := range []string{
		"rest_route=/batch/v1",
		"rest_route=//batch/v1",
		"foo=1&rest_route=/batch/v1",
	} {
		if !m.match(query) {
			t.Errorf("%q is not matched by the default payload patterns", query)
		}
	}

	// ?rest_route= is how a WordPress site addresses its own REST API when pretty
	// permalinks are off. Only the batch endpoint is a probe; the rest is traffic.
	for _, query := range []string{
		"rest_route=/wp/v2/posts",
		"rest_route=/wp/v2/users&per_page=1",
	} {
		if m.match(query) {
			t.Errorf("%q matched a default payload pattern; too broad", query)
		}
	}
}

// The console ships its own login gate — an "Access token" field that stores what
// you type in sessionStorage and validates it against /api/health. That gate can
// only do its job if the browser can fetch the page holding it, so the three
// static assets must be served WITHOUT a token while every data endpoint keeps
// demanding one. Authenticating the assets too made the console unreachable from
// a browser entirely: you got the 401 JSON body and no way to enter a token.
func TestConsoleAssetsLoadWithoutTokenButDataDoesNot(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.Admin.Enabled = true
		c.Admin.Token = token
	})

	for _, tc := range []struct{ path, contentType, needle string }{
		{"/__scanguard/", "text/html", `<label for="token">`},
		{"/__scanguard/index.html", "text/html", `id="gate-form"`},
		{"/__scanguard/app.css", "text/css", ""},
		{"/__scanguard/app.js", "application/javascript", "X-Scanguard-Token"},
	} {
		rec := send(h, "GET", tc.path, "203.0.113.21:1", nil)
		if rec.Code != 200 {
			t.Errorf("%s without a token returned %d, want 200 — the login gate cannot render", tc.path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.contentType) {
			t.Errorf("%s served Content-Type %q, want %q", tc.path, ct, tc.contentType)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("%s served an empty body", tc.path)
		}
		if tc.needle != "" && !strings.Contains(rec.Body.String(), tc.needle) {
			t.Errorf("%s does not contain %q", tc.path, tc.needle)
		}
	}

	// The other half of the contract, that serving the shell opened up nothing
	// that reads or changes state, is TestEveryAdminRouteAnswersEachCallerAndMethod's.
}

// Same contract for a uiMode instance, which serves the console at its router
// root rather than under the admin prefix.
func TestConsoleAssetsLoadWithoutTokenInUIMode(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.UIMode = true
		c.Admin.Token = token
	})

	rec := send(h, "GET", "/", "203.0.113.22:1", nil)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `<label for="token">`) {
		t.Errorf("uiMode console root returned %d without a token, want 200 with the access-token gate", rec.Code)
	}
	if got := send(h, "GET", "/api/state", "203.0.113.22:1", nil).Code; got != 401 {
		t.Errorf("uiMode /api/state without a token returned %d, want 401", got)
	}
}

func TestAdminReadOnlyRefusesMutations(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.Admin.Enabled = true
		c.Admin.Token = token
		c.Admin.ReadOnly = true
	})

	rec := send(h, "DELETE", "/__scanguard/api/bans?key=1.2.3.4", "203.0.113.10:1",
		map[string]string{"X-Scanguard-Token": token, "X-Scanguard-Action": "1"})
	if rec.Code != 403 {
		t.Fatalf("read-only mode returned %d for a mutation, want 403", rec.Code)
	}
}

// Refusing to ban an allowlisted or trusted address protects the operator from a
// single mistyped click taking their own site down.
func TestManualBanRefusesProtectedAddresses(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.Admin.Enabled = true
		c.Admin.Token = token
		c.Allowlist.CIDRs = []string{"198.51.100.0/24"}
		c.ClientIP.TrustedProxies = []string{"10.0.0.0/8"}
	})

	hdr := map[string]string{
		"X-Scanguard-Token":  token,
		"X-Scanguard-Action": "1",
		"Content-Type":       "application/json",
	}
	for _, target := range []string{"198.51.100.5", "10.1.2.3"} {
		req := httptest.NewRequest("POST", "/__scanguard/api/bans",
			strings.NewReader(fmt.Sprintf(`{"key":%q,"duration":"1h"}`, target)))
		req.RemoteAddr = "203.0.113.11:1"
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Errorf("banning the protected address %s returned %d, want 409", target, rec.Code)
		}
	}
}

func TestUIModeNeverCallsNext(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.UIMode = true
		c.Admin.Token = token
	})

	rec := send(h, "GET", "/anything/at/all", "203.0.113.12:1",
		map[string]string{"X-Scanguard-Token": token})
	if rec.Header().Get("X-Backend") == "reached" {
		t.Fatal("a uiMode instance must never forward to the backend")
	}
	if rec.Code != 404 {
		t.Errorf("an unknown console path returned %d, want 404", rec.Code)
	}

	rec = send(h, "GET", "/", "203.0.113.12:1", map[string]string{"X-Scanguard-Token": token})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<title>scanguard</title>") {
		t.Error("a uiMode instance must serve the console at its router root")
	}
}

// sendCancelled issues a request whose context is already dead, so any tarpit
// releases immediately. Used to set up a ban without paying the delay.
func sendCancelled(h http.Handler, target, remote string) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest("GET", target, nil).WithContext(ctx)
	req.RemoteAddr = remote
	h.ServeHTTP(httptest.NewRecorder(), req)
}

func TestTarpitDelaysRejectedRequests(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Enforcement.Tarpit.Enabled = true
		c.Enforcement.Tarpit.Delay = "300ms"
		c.Enforcement.Tarpit.MaxConcurrent = 4
	})

	sendCancelled(h, "/wp-login.php", "203.0.113.13:1")

	start := time.Now()
	rec := send(h, "GET", "/", "203.0.113.13:1", nil)
	elapsed := time.Since(start)

	if rec.Code != 403 {
		t.Fatalf("got %d, want 403", rec.Code)
	}
	if elapsed < 250*time.Millisecond {
		t.Errorf("the rejection took %v, want roughly the configured 300ms delay", elapsed)
	}
}

// Every tarpitted request pins a goroutine and a socket, so a client that hangs
// up must release both immediately. Without this, a scanner holding a thousand
// connections turns the tarpit into a denial of service against its own host.
func TestTarpitAbortsWhenTheClientDisconnects(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Enforcement.Tarpit.Enabled = true
		c.Enforcement.Tarpit.Delay = "30s"
		c.Enforcement.Tarpit.MaxConcurrent = 1
	})

	sendCancelled(h, "/wp-login.php", "203.0.113.14:1")

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	req.RemoteAddr = "203.0.113.14:1"

	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), req)
		close(done)
	}()

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the tarpit did not release when the client disconnected")
	}
}

func TestNewRejectsMissingArguments(t *testing.T) {
	if _, err := New(context.Background(), okBackend(), nil, "x"); err == nil {
		t.Error("a nil configuration must be refused")
	}
	if _, err := New(context.Background(), nil, CreateConfig(), "x"); err == nil {
		t.Error("a nil next handler must be refused")
	}
}

// The console and the detector are two middleware definitions sharing one
// runtime. Configuring the console must not turn every route the DETECTOR
// protects into a second, unguarded entrance to that console: the console is
// normally the only thing behind an IP allowlist, and the static UI is served
// without a token by design.
func TestDetectorDoesNotServeTheConsoleOfASiblingInstance(t *testing.T) {
	instance := t.Name()
	defer resetRuntime(instance)

	detectorCfg := CreateConfig()
	detectorCfg.InstanceName = instance

	consoleCfg := CreateConfig()
	consoleCfg.InstanceName = instance
	consoleCfg.UIMode = true
	consoleCfg.Admin.Enabled = true
	consoleCfg.Admin.Token = ruleToken

	// Build the console first, so the detector is constructed against a runtime
	// that already has an admin surface. This is the ordering that leaked.
	console, err := New(context.Background(), okBackend(), consoleCfg, "console@test")
	if err != nil {
		t.Fatalf("New console: %v", err)
	}
	detector, err := New(context.Background(), okBackend(), detectorCfg, "detector@test")
	if err != nil {
		t.Fatalf("New detector: %v", err)
	}

	// The console still serves, on its own router, at the raw path.
	if got := send(console, "GET", "/", "203.0.113.70:1", nil).Code; got != http.StatusOK {
		t.Errorf("the console stopped serving its own UI, got %d", got)
	}

	// The detector must not. It passes the request to the backend instead, which
	// is what any other unrecognised path would do.
	for _, p := range []string{"/__scanguard/", "/__scanguard/index.html", "/__scanguard/app.js"} {
		rec := send(detector, "GET", p, "203.0.113.71:1", nil)
		if strings.Contains(rec.Body.String(), "gate-form") {
			t.Errorf("%s served the console UI from a detection route", p)
		}
		if ct := rec.Header().Get("Content-Type"); strings.HasPrefix(ct, "text/html") {
			t.Errorf("%s served Content-Type %q from a detection route", p, ct)
		}
	}
	// The API must be unreachable there too, token or not.
	rec := send(detector, "GET", "/__scanguard/api/state", "203.0.113.72:1",
		map[string]string{"X-Scanguard-Token": ruleToken})
	if strings.Contains(rec.Body.String(), "\"stats\"") {
		t.Error("the admin API answered on a detection route")
	}
}

// ...unless the operator explicitly asks for it. This is the documented opt-in
// back into the old implicit behaviour.
func TestServeOnDetectionRoutesReopensTheConsoleDeliberately(t *testing.T) {
	instance := t.Name()
	defer resetRuntime(instance)

	consoleCfg := CreateConfig()
	consoleCfg.InstanceName = instance
	consoleCfg.UIMode = true
	consoleCfg.Admin.Enabled = true
	consoleCfg.Admin.Token = ruleToken
	consoleCfg.Admin.ServeOnDetectionRoutes = true

	detectorCfg := CreateConfig()
	detectorCfg.InstanceName = instance

	if _, err := New(context.Background(), okBackend(), consoleCfg, "console@test"); err != nil {
		t.Fatalf("New console: %v", err)
	}
	detector, err := New(context.Background(), okBackend(), detectorCfg, "detector@test")
	if err != nil {
		t.Fatalf("New detector: %v", err)
	}

	if got := send(detector, "GET", "/__scanguard/", "203.0.113.73:1", nil); !strings.Contains(got.Body.String(), "gate-form") {
		t.Errorf("the opt-in did not reopen the console on detection routes, got %d", got.Code)
	}
}

// Prefix mode is a separate, explicit choice and is unaffected: a DETECTION
// middleware that declares its own admin block asked to serve the console on its
// own router, and still does.
func TestPrefixModeStillServesTheConsole(t *testing.T) {
	instance := t.Name()
	defer resetRuntime(instance)

	cfg := CreateConfig()
	cfg.InstanceName = instance
	cfg.Admin.Enabled = true
	cfg.Admin.Token = ruleToken

	h, err := New(context.Background(), okBackend(), cfg, "scanguard@test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if rec := send(h, "GET", "/__scanguard/", "203.0.113.74:1", nil); !strings.Contains(rec.Body.String(), "gate-form") {
		t.Errorf("prefix mode stopped serving the console, got %d", rec.Code)
	}
}

// Consoles sharing an instanceName share its bans and rules, but each answers
// with its own admin block, whichever one Traefik builds last. With one block
// per runtime, a read-only team console made the main console read-only, and an
// SSO console made a token console take any X-Forwarded-User.
func TestSiblingConsolesKeepTheirOwnAdminBlock(t *testing.T) {
	const teamToken = "team-console-token-0123"
	consoles := map[string]func(*Config){
		"main": func(c *Config) { c.UIMode, c.Admin.Enabled, c.Admin.Token = true, true, ruleToken },
		"team": func(c *Config) {
			c.UIMode, c.Admin.Enabled, c.Admin.Token, c.Admin.ReadOnly = true, true, teamToken, true
		},
		"sso": func(c *Config) { c.UIMode, c.Admin.Enabled, c.Admin.TrustForwardedUser = true, true, true },
	}
	token := func(v string) map[string]string { return map[string]string{headerToken: v, headerAction: "1"} }
	user := map[string]string{headerSSOUser: "alice@example.org", headerAction: "1"}
	for _, order := range [][]string{{"main", "sso", "team"}, {"team", "main", "sso"}, {"sso", "team", "main"}} {
		t.Run(order[2]+" built last", func(t *testing.T) {
			instance := t.Name()
			resetRuntime(instance)
			buildOn(t, instance, "detector@file", nil)
			h := map[string]http.Handler{}
			for _, name := range order {
				h[name] = buildOn(t, instance, name+"@file", consoles[name])
			}
			for _, c := range []struct {
				console, who string
				headers      map[string]string
				want         int
			}{
				{"main", "its own token", token(ruleToken), http.StatusOK},
				{"main", "the team token", token(teamToken), http.StatusUnauthorized},
				{"main", "a forwarded user", user, http.StatusUnauthorized},
				{"team", "its own token", token(teamToken), http.StatusForbidden},
				{"team", "the main token", token(ruleToken), http.StatusUnauthorized},
				{"team", "a forwarded user", user, http.StatusUnauthorized},
				{"sso", "a forwarded user", user, http.StatusOK},
				{"sso", "the main token", token(ruleToken), http.StatusUnauthorized},
			} {
				req := httptest.NewRequest("POST", "/api/bans", strings.NewReader(`{"key":"198.51.100.7","duration":"1m"}`))
				req.RemoteAddr = "203.0.113.30:1"
				for k, v := range c.headers {
					req.Header.Set(k, v)
				}
				rec := httptest.NewRecorder()
				h[c.console].ServeHTTP(rec, req)
				if rec.Code != c.want {
					t.Errorf("%s console, %s: a ban answered %d, want %d", c.console, c.who, rec.Code, c.want)
				}
			}

			// What stays shared: a rule saved on main reaches the team console,
			// beside the ban main made.
			if rec := ruleRequestAt(t, h["main"], "PUT", map[string]interface{}{"dryRun": true}, "/api/rules"); rec.Code != http.StatusOK {
				t.Fatalf("main console rule save: %d %s", rec.Code, rec.Body)
			}
			rec := send(h["team"], "GET", "/api/state", "203.0.113.30:1", map[string]string{headerToken: teamToken})
			var st StateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
				t.Fatalf("team state: %d %s", rec.Code, rec.Body)
			}
			if !st.ReadOnly || !st.DryRun || st.BansTotal != 1 {
				t.Errorf("team console state: readOnly=%v dryRun=%v bans=%d, want true, true, 1",
					st.ReadOnly, st.DryRun, st.BansTotal)
			}
		})
	}
}

// eventLogSize and serveOnDetectionRoutes are one value per runtime. Consoles on
// one instanceName that disagree on either are a configuration error, whatever
// the build order: the one Traefik builds second is refused, naming both values
// and the instance, and changes nothing. Before, it silently won.
func TestSiblingConsolesThatDisagreeOnSharedSettingsAreRefused(t *testing.T) {
	consoles := map[string]func(*Config){
		"main": func(c *Config) { c.UIMode, c.Admin.Enabled, c.Admin.Token = true, true, ruleToken },
		"team": func(c *Config) {
			c.UIMode, c.Admin.Enabled, c.Admin.Token, c.Admin.ReadOnly = true, true, "team-console-token-0123", true
		},
	}
	for setting, c := range map[string]struct {
		differ     func(*Config)
		main, team string
	}{
		"eventLogSize":           {func(c *Config) { c.Admin.EventLogSize = 1200 }, "500", "1200"},
		"serveOnDetectionRoutes": {func(c *Config) { c.Admin.ServeOnDetectionRoutes = true }, "false", "true"},
	} {
		for _, order := range [][]string{{"main", "team"}, {"team", "main"}} {
			t.Run(setting+"/"+order[1]+" built second", func(t *testing.T) {
				instance := t.Name()
				resetRuntime(instance)
				buildOn(t, instance, "detector@file", nil)
				mutate := func(name string) func(*Config) {
					return func(cfg *Config) {
						consoles[name](cfg)
						if name == "team" {
							c.differ(cfg)
						}
					}
				}
				buildOn(t, instance, order[0]+"@file", mutate(order[0]))
				before := *registry[instance].settings()

				cfg := CreateConfig()
				cfg.InstanceName = instance
				mutate(order[1])(cfg)
				_, err := New(context.Background(), okBackend(), cfg, order[1]+"@file")
				if err == nil {
					t.Fatalf("a console disagreeing on %s with its sibling was loaded", setting)
				}
				for _, want := range []string{instance, setting, c.main, c.team, order[0] + "@file"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the refusal does not name %q: %v", want, err)
					}
				}
				after := registry[instance].settings()
				if after.eventLogSize != before.eventLogSize || after.adminServeShared != before.adminServeShared {
					t.Errorf("the refused console changed the shared settings: eventLogSize %d -> %d, serveOnDetectionRoutes %v -> %v",
						before.eventLogSize, after.eventLogSize, before.adminServeShared, after.adminServeShared)
				}
			})
		}
	}
}

// The check compares consoles built in one reload. A reload that changes the
// value on every console in one edit is not refused for the value the other
// console held in the reload before.
func TestConsolesChangingSharedSettingsTogetherStillLoad(t *testing.T) {
	instance := t.Name()
	resetRuntime(instance)
	for _, size := range []int{500, 1200} {
		for _, name := range []string{"main", "team"} {
			buildOn(t, instance, name+"@file", func(c *Config) {
				c.UIMode, c.Admin.Enabled, c.Admin.Token, c.Admin.EventLogSize = true, true, ruleToken+name, size
			})
		}
		// Traefik reloads at most every providersThrottleDuration (2s).
		registryMu.Lock()
		lastBuild = lastBuild.Add(-2 * buildPassGap)
		registryMu.Unlock()
	}
	if got := len(registry[instance].events.all.buf); got != 1200 {
		t.Errorf("event ring holds %d entries, want the consoles' new 1200", got)
	}
}

// Crawler policy. The default must be "no opinion": a crawler is not a scanner,
// and defaultCrawlers must not leak into the ruleset unless asked for.
func TestCrawlerPolicyDefaultsToIgnore(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.UserAgent.Enabled = true
		c.Detectors.UserAgent.UseDefaults = true
	})
	ua := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)"}
	if got := send(h, "GET", "/", "203.0.113.80:1", ua).Code; got != http.StatusOK {
		t.Errorf("a crawler was banned with no crawler policy set, got %d", got)
	}
}

func TestCrawlerPolicyBan(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.UserAgent.Enabled = true
		c.Detectors.UserAgent.UseDefaults = true
		c.Detectors.UserAgent.Crawlers = crawlersBan
	})
	ua := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"}
	if got := send(h, "GET", "/", "203.0.113.81:1", ua).Code; got != http.StatusForbidden {
		t.Errorf("crawlers: ban did not block a listed crawler, got %d", got)
	}
	// A search engine must survive it. Banning Googlebot is the failure mode this
	// list is curated to avoid.
	google := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"}
	if got := send(h, "GET", "/", "203.0.113.82:1", google).Code; got != http.StatusOK {
		t.Errorf("crawlers: ban blocked Googlebot, got %d", got)
	}
}

// exempt must beat every detector, not just the user-agent one: that is the whole
// point of routing it through the allowlist.
func TestCrawlerPolicyExemptBeatsOtherDetectors(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.UserAgent.Enabled = true
		c.Detectors.UserAgent.UseDefaults = true
		c.Detectors.UserAgent.Crawlers = crawlersExempt
	})
	ua := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; SemrushBot/7~bl; +http://www.semrush.com/bot.html)"}
	// /wp-login.php is a signature hit for anybody else.
	if got := send(h, "GET", "/wp-login.php", "203.0.113.83:1", ua).Code; got != http.StatusOK {
		t.Errorf("crawlers: exempt did not exempt a listed crawler from signatures, got %d", got)
	}
	if got := send(h, "GET", "/wp-login.php", "203.0.113.84:1", nil).Code; got != http.StatusForbidden {
		t.Errorf("the signature detector stopped working for everyone else, got %d", got)
	}
}

func TestCrawlerPolicyRejectsAnUnknownValue(t *testing.T) {
	cfg := CreateConfig()
	cfg.InstanceName = t.Name()
	cfg.Detectors.UserAgent.Crawlers = "block-em-all"
	if _, err := New(context.Background(), okBackend(), cfg, "scanguard@test"); err == nil {
		t.Fatal("an unrecognised crawler policy started up instead of failing")
	} else if !strings.Contains(err.Error(), "crawlers") {
		t.Errorf("the error should name the setting, got: %v", err)
	}
}

// buildOn stands up a middleware definition on a NAMED instance, so a test can
// create two definitions that share one runtime. That is the configuration the
// per-router crawler policy exists for, and the one build() cannot express.
func buildOn(t *testing.T, instance, router string, mutate func(*Config)) http.Handler {
	t.Helper()
	// Not reset here: several routers share one instance on purpose. The
	// first build of a test resets it and cleanup
	// drops it.
	t.Cleanup(func() { resetRuntime(instance) })
	cfg := CreateConfig()
	cfg.InstanceName = instance
	cfg.Detectors.UserAgent.Enabled = true
	cfg.Detectors.UserAgent.UseDefaults = true
	if mutate != nil {
		mutate(cfg)
	}
	h, err := New(context.Background(), okBackend(), cfg, router)
	if err != nil {
		t.Fatalf("New(%s): %v", router, err)
	}
	return h
}

func crawlerUA() map[string]string {
	return map[string]string{"User-Agent": "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"}
}

// The point of the whole setting: one instance, one ban list, two routers that
// disagree about crawlers.
func TestCrawlerPolicyIsPerRouterOnASharedInstance(t *testing.T) {
	blocking := buildOn(t, t.Name(), "parked@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersBlock
	})
	serving := buildOn(t, t.Name(), "content@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersIgnore
	})
	if got := send(blocking, "GET", "/", "203.0.113.90:1", crawlerUA()).Code; got != http.StatusForbidden {
		t.Errorf("crawlers: block served a crawler, got %d", got)
	}
	if got := send(serving, "GET", "/", "203.0.113.91:1", crawlerUA()).Code; got != http.StatusOK {
		t.Errorf("crawlers: ignore refused a crawler, got %d", got)
	}
}

// "block" must not write to the shared ban list — that is the only thing that
// distinguishes it from "ban", and the reason it exists.
func TestCrawlerBlockDoesNotLeakToAnotherRouter(t *testing.T) {
	blocking := buildOn(t, t.Name(), "parked@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersBlock
	})
	serving := buildOn(t, t.Name(), "content@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersIgnore
	})
	const src = "203.0.113.92:1"
	if got := send(blocking, "GET", "/", src, crawlerUA()).Code; got != http.StatusForbidden {
		t.Fatalf("setup: crawlers: block served a crawler, got %d", got)
	}
	if got := len(registry[t.Name()].store().list(time.Now())); got != 0 {
		t.Errorf("crawlers: block wrote %d ban record(s); it must write none", got)
	}
	// Same source, other router: must still be served.
	if got := send(serving, "GET", "/", src, crawlerUA()).Code; got != http.StatusOK {
		t.Errorf("a crawler blocked on one router was refused on another, got %d", got)
	}
}

// The mirror, and the reason "block" had to be added: "ban" is instance-wide, so
// setting "ignore" on the content router does NOT rescue a banned crawler. Pin it
// so nobody "fixes" this by accident and so the documentation stays honest.
func TestCrawlerBanDoesLeakToAnotherRouter(t *testing.T) {
	banning := buildOn(t, t.Name(), "parked@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersBan
	})
	serving := buildOn(t, t.Name(), "content@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersIgnore
	})
	const src = "203.0.113.93:1"
	if got := send(banning, "GET", "/", src, crawlerUA()).Code; got != http.StatusForbidden {
		t.Fatalf("setup: crawlers: ban served a crawler, got %d", got)
	}
	if got := send(serving, "GET", "/", src, crawlerUA()).Code; got != http.StatusForbidden {
		t.Errorf("crawlers: ban is documented as instance-wide, but the other router served the source (%d)", got)
	}
}

// "exempt" is the one policy that forgives an existing ban, because the allowlist
// is consulted before the ban list.
func TestCrawlerExemptForgivesABanFromAnotherRouter(t *testing.T) {
	banning := buildOn(t, t.Name(), "parked@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersBan
	})
	exempting := buildOn(t, t.Name(), "content@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersExempt
	})
	const src = "203.0.113.94:1"
	if got := send(banning, "GET", "/", src, crawlerUA()).Code; got != http.StatusForbidden {
		t.Fatalf("setup: crawlers: ban served a crawler, got %d", got)
	}
	if got := send(exempting, "GET", "/", src, crawlerUA()).Code; got != http.StatusOK {
		t.Errorf("crawlers: exempt did not forgive a ban from another router, got %d", got)
	}
}

// A definition that states no policy inherits the instance-wide one.
func TestCrawlerPolicyFallsBackToTheInstanceValue(t *testing.T) {
	stated := buildOn(t, t.Name(), "parked@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersBlock
	})
	silent := buildOn(t, t.Name(), "other@file", nil)
	if got := send(stated, "GET", "/", "203.0.113.95:1", crawlerUA()).Code; got != http.StatusForbidden {
		t.Fatalf("setup: crawlers: block served a crawler, got %d", got)
	}
	if got := send(silent, "GET", "/", "203.0.113.96:1", crawlerUA()).Code; got != http.StatusForbidden {
		t.Errorf("a router that stated no policy did not inherit the instance value, got %d", got)
	}
}

// Two detection middlewares on one instance publish to ONE settings object, and
// whichever New() runs last wins. A declared policy survives that because each
// handler captures its own value in New() — this pins that, in both build orders,
// across a reload.
//
// Note what it does NOT prove: removing the configFingerprint exclusion does not
// make this fail, because the per-handler capture is what carries the value, not
// the shared settings. TestCrawlerPolicyIsExcludedFromTheConfigFingerprint is the
// test that actually guards the exclusion; this one guards the capture.
func TestCrawlerPolicySurvivesAReloadInEitherBuildOrder(t *testing.T) {
	for _, order := range []struct {
		name  string
		first string
	}{{"block-first", crawlersBlock}, {"ignore-first", crawlersIgnore}} {
		t.Run(order.name, func(t *testing.T) {
			instance := t.Name()
			resetRuntime(instance)
			defer resetRuntime(instance)

			mk := func() (http.Handler, http.Handler) {
				// rejectStatus is shared, not per-router: it proves the settings
				// object itself survived rather than being rebuilt by the sibling.
				b := buildOn(t, instance, "parked@file", func(c *Config) {
					c.Detectors.UserAgent.Crawlers = crawlersBlock
					c.Enforcement.RejectStatus = http.StatusNotFound
				})
				i := buildOn(t, instance, "content@file", func(c *Config) {
					c.Detectors.UserAgent.Crawlers = crawlersIgnore
					c.Enforcement.RejectStatus = http.StatusNotFound
				})
				return b, i
			}
			if order.first == crawlersIgnore {
				// Build them the other way round on the first pass too.
				i := buildOn(t, instance, "content@file", func(c *Config) {
					c.Detectors.UserAgent.Crawlers = crawlersIgnore
					c.Enforcement.RejectStatus = http.StatusNotFound
				})
				_ = i
			}
			blocking, serving := mk()
			// Now simulate a Traefik reload: New() runs again for both.
			blocking, serving = mk()

			if got := send(blocking, "GET", "/", "203.0.113.97:1", crawlerUA()).Code; got != http.StatusNotFound {
				t.Errorf("after reload the blocking router answered %d, want 404 (shared rejectStatus + per-router block)", got)
			}
			if got := send(serving, "GET", "/", "203.0.113.98:1", crawlerUA()).Code; got != http.StatusOK {
				t.Errorf("after reload the serving router refused a crawler (%d): the sibling clobbered its policy", got)
			}
		})
	}
}

// Pins the fingerprint exclusion directly, so a regression names itself instead
// of showing up as a flaky ordering failure above.
func TestCrawlerPolicyIsExcludedFromTheConfigFingerprint(t *testing.T) {
	a, b := CreateConfig(), CreateConfig()
	a.Detectors.UserAgent.Crawlers = crawlersBlock
	b.Detectors.UserAgent.Crawlers = crawlersIgnore
	if configFingerprint(a) != configFingerprint(b) {
		t.Error("configs differing only in the crawler policy hashed differently; siblings will clobber each other on every reload")
	}
	// The exclusion must be surgical: any other difference must still be seen.
	b.Detectors.UserAgent.Crawlers = crawlersBlock
	b.Detectors.UserAgent.BanEmptyUA = true
	if configFingerprint(a) == configFingerprint(b) {
		t.Error("configs differing in banEmptyUA hashed equal; the fingerprint is blind to real changes")
	}
	// And it must not mutate the caller's config.
	if a.Detectors.UserAgent.Crawlers != crawlersBlock {
		t.Error("configFingerprint modified the config it was handed")
	}
}

// The secrets stay out of configFingerprint, which reaches every console reader
// through rulesStamp, and are compared beside it: rotating any one of them must
// still count as a configuration change.
func TestSecretsAreComparedNotHashed(t *testing.T) {
	base := func() *Config {
		c := CreateConfig()
		c.Store.Redis.Password = "first-password-0"
		c.Admin.Token = "first-token-0123456789"
		c.Notify.AbuseIPDB.APIKey = "first-key"
		c.Notify.Chat.URL = "https://chat.example.test/first"
		c.Notify.Webhooks = []WebhookConfig{{
			URL:     "https://hooks.example.test/first",
			Headers: map[string]string{"Authorization": "Bearer first"},
		}}
		return c
	}
	rotations := map[string]func(*Config){
		"store.redis.password":       func(c *Config) { c.Store.Redis.Password = "rotated-password-0" },
		"admin.token":                func(c *Config) { c.Admin.Token = "rotated-token-0123456789" },
		"notify.abuseipdb.apiKey":    func(c *Config) { c.Notify.AbuseIPDB.APIKey = "rotated-key" },
		"notify.chat.url":            func(c *Config) { c.Notify.Chat.URL = "https://chat.example.test/rotated" },
		"notify.webhooks[0].url":     func(c *Config) { c.Notify.Webhooks[0].URL = "https://hooks.example.test/rotated" },
		"notify.webhooks[0].headers": func(c *Config) { c.Notify.Webhooks[0].Headers["Authorization"] = "Bearer rotated" },
	}
	if !sameConfig(newConfigID(base()), newConfigID(base())) {
		t.Fatal("two identical configurations compared different")
	}
	for name, rotate := range rotations {
		a, b := base(), base()
		rotate(b)
		if configFingerprint(a) != configFingerprint(b) {
			t.Errorf("%s reaches the hash", name)
		}
		if sameConfig(newConfigID(a), newConfigID(b)) {
			t.Errorf("rotating %s did not count as a configuration change", name)
		}
	}
}

// End to end: a secret-only reload applies, rebuilds the notifier when it was a
// notify credential, and leaves rulesStamp alone.
func TestARotatedSecretAppliesWithoutMovingTheRulesStamp(t *testing.T) {
	_, rt := consoleHandler(t, func(c *Config) { c.Notify.AbuseIPDB.APIKey = "first-key" })
	stamp, notifier := rt.rulesStamp(), rt.notifier()

	reloadDetector(t, t.Name(), func(c *Config) {
		c.Admin.Token = "rotated-token-0123456789"
		c.Notify.AbuseIPDB.APIKey = "rotated-key"
	})
	if got := rt.settings().adminToken; got != "rotated-token-0123456789" {
		t.Errorf("the rotated admin token was not applied: %q", got)
	}
	if rt.notifier() == notifier {
		t.Error("a rotated AbuseIPDB key did not rebuild the notifier")
	}
	if rt.rulesStamp() != stamp {
		t.Error("rulesStamp moved with a secret")
	}
}

// A crawler refused by policy is not the same finding as a scanner, and filing
// them under one detector made the statistics lie. SemrushBot-BA is the ordering
// canary: it is in defaultUserAgents as a scanner AND matches the crawler list.
func TestCrawlerHitIsLabelledDistinctlyFromAScannerUserAgent(t *testing.T) {
	h := buildOn(t, t.Name(), "parked@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersBlock
	})
	rt := registry[t.Name()]

	send(h, "GET", "/", "203.0.113.99:1", crawlerUA())
	send(h, "GET", "/", "203.0.113.100:1", map[string]string{
		"User-Agent": "Mozilla/5.0 (compatible; SemrushBot-BA; +http://www.semrush.com/bot.html)"})

	var sawCrawler, sawScanner bool
	for _, e := range rt.events.recent(0) {
		switch e.Detector {
		case detectorCrawler:
			sawCrawler = true
		case detectorUserAgent:
			sawScanner = true
		}
	}
	if !sawCrawler {
		t.Error("a crawler hit was not reported under the crawler detector")
	}
	if !sawScanner {
		t.Error("SemrushBot-BA stopped reporting as a scanner user-agent; the crawler matcher is being consulted first")
	}
}

// The exempt reason feeds the console's "why was this skipped" tally, where
// "allowlist-user-agent" for something nobody put in the allowlist is a puzzle.
func TestCrawlerExemptIsReportedAsItsOwnReason(t *testing.T) {
	h := buildOn(t, t.Name(), "content@file", func(c *Config) {
		c.Detectors.UserAgent.Crawlers = crawlersExempt
	})
	rt := registry[t.Name()]
	send(h, "GET", "/wp-login.php", "203.0.113.101:1", crawlerUA())
	found := false
	for _, e := range rt.topExempt.top(0) {
		if e.Key == exemptCrawler {
			found = true
		}
	}
	if !found {
		t.Errorf("a crawler exemption was not tallied as %q", exemptCrawler)
	}
}

// observeResponse wraps the ResponseWriter, and a wrapper that swallows Flush
// turns every Server-Sent Events route behind this middleware into a stream that
// delivers nothing until it ends. respwriter.go forwards Flush and says SSE
// depends on it; nothing asserted it, and the only Flush in the tests was a no-op
// bench helper, so the delegation could have been removed without a failure.
//
// The test streams through a real server rather than a ResponseRecorder: a
// recorder buffers by definition, so it cannot tell a forwarded flush from a
// dropped one.
//
// Every wait is bounded and the handler is always released. A swallowed flush
// stalls the client inside http.Get, before a single byte of body is read -- the
// headers have not been sent either -- so a test that only guarded the body read
// would hang here instead of failing.
func TestObserveResponseDoesNotBufferServerSentEvents(t *testing.T) {
	defer resetRuntime(t.Name())

	flusherSeen := make(chan bool, 1)
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }

	backend := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("Content-Type", "text/event-stream")
		rw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(rw, "data: first\n\n")

		f, ok := rw.(http.Flusher)
		flusherSeen <- ok
		if !ok {
			return
		}
		f.Flush()

		// Still inside the handler. If the first event only reaches the client
		// after this returns, the flush was swallowed.
		<-release
		_, _ = io.WriteString(rw, "data: second\n\n")
	})

	cfg := CreateConfig()
	cfg.InstanceName = t.Name()
	cfg.ObserveResponse = true
	// badPaths is what makes needsResponse true, so the writer is actually wrapped.
	// Without it scanguard.go never constructs a responseObserver and the test
	// would pass while proving nothing.
	cfg.Detectors.BadPaths.Enabled = true

	h, err := New(context.Background(), backend, cfg, "scanguard@test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	srv := httptest.NewServer(h)
	// LIFO: unblock the handler first, so srv.Close() is not waiting on a request
	// that is waiting on us.
	defer srv.Close()
	defer unblock()

	type read struct {
		line string
		err  error
	}
	first := make(chan read, 1)
	go func() {
		resp, err := http.Get(srv.URL + "/events")
		if err != nil {
			first <- read{"", err}
			return
		}
		defer resp.Body.Close()
		line, err := bufio.NewReader(resp.Body).ReadString('\n')
		first <- read{line, err}
	}()

	select {
	case ok := <-flusherSeen:
		if !ok {
			t.Fatal("the wrapped ResponseWriter no longer implements http.Flusher")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the backend handler was never reached")
	}

	select {
	case got := <-first:
		if got.err != nil {
			t.Fatalf("reading the first event: %v", got.err)
		}
		if !strings.Contains(got.line, "first") {
			t.Fatalf("first event was %q, want it to contain \"first\"", got.line)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first event never arrived while the handler was still running: " +
			"Flush is not reaching the underlying ResponseWriter, so SSE buffers")
	}
}

// A dry run is only useful if it reports what enforcement WOULD have done. It
// used to report something else entirely: because no ban was written, the source
// was re-detected on every subsequent request and climbed the escalation ladder
// each time. On a live deployment one source reached offence 514 and a reported
// duration of 30d where enforcement would have said 1h, and 923 "would-ban"
// events came from just 23 sources.
func TestDryRunBansEachSourceOnceInsteadOfEscalatingForever(t *testing.T) {
	h := build(t, func(c *Config) { c.DryRun = true })
	rt := registry[t.Name()]

	const probes = 25
	for i := 0; i < probes; i++ {
		rec := send(h, "GET", fmt.Sprintf("/wp-admin/%d.php", i), "203.0.113.60:1", nil)
		if rec.Code == 403 {
			t.Fatalf("probe %d was blocked; a dry run must never block", i)
		}
		if rec.Header().Get("X-Backend") != "reached" {
			t.Fatalf("probe %d never reached the backend", i)
		}
	}

	var bans []Event
	for _, e := range rt.events.recent(0) {
		if e.Kind == eventBan {
			bans = append(bans, e)
		}
	}
	if len(bans) != 1 {
		t.Fatalf("%d probes produced %d would-ban events, want exactly 1", probes, len(bans))
	}
	if !bans[0].DryRun {
		t.Error("the would-ban event is not marked as a dry run")
	}
	if bans[0].BanFor != "1h" {
		t.Errorf("would-ban duration is %q, want the first rung 1h", bans[0].BanFor)
	}

	// Nothing may reach the real ban list, or turning dryRun off later would
	// enforce bans that were only ever hypothetical.
	if got := len(rt.store().list(time.Now())); got != 0 {
		t.Errorf("the real ban list holds %d entries after a dry run, want 0", got)
	}
}

// Decay is measured from the end of the previous ban, not from the offence that
// caused it. Measuring from the offence charges the ban's own duration against
// the decay period, which pins the ladder at whichever rung equals the decay:
// with the shipped 1h/24h/7d/30d ladder and a 24h decay, a source released from
// its 24h ban has by definition been quiet for 24h and drops back to rung 1.
// Observed on a real source that oscillated 1h/24h for nine days across fourteen
// bans without ever reaching 7d.
func TestEscalationClimbsAcrossABanExpiry(t *testing.T) {
	c := newCounters(100)
	key := netip.MustParsePrefix("203.0.113.61/32")
	const decay = 24 * time.Hour
	ladder := func(offence int) time.Duration {
		switch offence {
		case 1:
			return time.Hour
		case 2:
			return 24 * time.Hour
		}
		return 7 * 24 * time.Hour
	}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// Rung 1: a 1h ban.
	if got, _ := c.recordOffence(key, now, decay, ladder); got != 1 {
		t.Fatalf("first offence recorded as %d, want 1", got)
	}

	// Re-offends an hour after that ban expired.
	now = now.Add(2 * time.Hour)
	if got, _ := c.recordOffence(key, now, decay, ladder); got != 2 {
		t.Fatalf("second offence recorded as %d, want 2", got)
	}

	// Re-offends a minute after the 24h ban expired. Before the fix this was 1,
	// forever, and rungs 3 and 4 were unreachable.
	now = now.Add(24*time.Hour + time.Minute)
	if got, _ := c.recordOffence(key, now, decay, ladder); got != 3 {
		t.Fatalf("third offence recorded as %d, want 3 — the ladder is pinned", got)
	}

	// A source that genuinely behaves after release must still decay: two full
	// decay periods of quiet after the ban ends drops it two rungs.
	now = now.Add(7*24*time.Hour + 2*decay + time.Minute)
	if got, _ := c.recordOffence(key, now, decay, ladder); got != 2 {
		t.Fatalf("after two quiet decay periods the offence count is %d, want 2", got)
	}
}

// The console offers a manual ban "by IP or CIDR" and the README advertises it,
// but a range ban was only ever stored: lookups are an exact map hit on the
// aggregated request key, so a /24 could never match the /32 a request arrives
// under. It showed as active in the console and blocked nothing.
func TestManualCIDRBanBlocksAddressesInsideIt(t *testing.T) {
	const token = "test-token-0123456789"
	h := build(t, func(c *Config) {
		c.Admin.Enabled = true
		c.Admin.Token = token
	})
	withAction := map[string]string{
		"X-Scanguard-Token":  token,
		"X-Scanguard-Action": "1",
	}

	req := httptest.NewRequest("POST", "/__scanguard/api/bans",
		strings.NewReader(`{"key":"198.51.100.0/24","duration":"1h","reason":"range test"}`))
	req.RemoteAddr = "203.0.113.62:1"
	for k, v := range withAction {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("manual range ban returned %d: %s", rec.Code, rec.Body.String())
	}

	// Every address inside the range is blocked, on an innocent path.
	for _, addr := range []string{"198.51.100.1:1", "198.51.100.55:1", "198.51.100.254:1"} {
		if got := send(h, "GET", "/", addr, nil).Code; got != 403 {
			t.Errorf("%s inside the banned /24 got %d, want 403", addr, got)
		}
	}
	// An address outside it is untouched.
	if got := send(h, "GET", "/", "192.0.2.1:1", nil).Code; got != 200 {
		t.Errorf("an address outside the banned /24 got %d, want 200", got)
	}

	// And unbanning the range releases it again.
	del := httptest.NewRequest("DELETE", "/__scanguard/api/bans?key=198.51.100.0/24", nil)
	del.RemoteAddr = "203.0.113.62:1"
	for k, v := range withAction {
		del.Header.Set(k, v)
	}
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, del)
	if delRec.Code != 200 {
		t.Fatalf("unbanning the range returned %d: %s", delRec.Code, delRec.Body.String())
	}
	if got := send(h, "GET", "/", "198.51.100.55:1", nil).Code; got != 200 {
		t.Errorf("still blocked after the range ban was lifted, got %d", got)
	}
}

// Traefik rebuilds every middleware on any dynamic-configuration change, and on a
// host running the docker provider that happens on every container start. The
// reload path swaps the store, the notifier and the geo cache while requests are
// reading them; those three were plain field writes under a lock the request path
// never takes. Run with -race, which is what CI does.
func TestConfigReloadIsSafeUnderConcurrentTraffic(t *testing.T) {
	name := t.Name()
	// The configuration has to actually CHANGE on each rebuild. acquireRuntime
	// short-circuits on an unchanged fingerprint, so reloading an identical config
	// never reaches the swaps and would make this test vacuous.
	newHandler := func(rps int) http.Handler {
		cfg := CreateConfig()
		cfg.InstanceName = name
		cfg.Detectors.RateAbuse.RPS = rps
		h, err := New(context.Background(), okBackend(), cfg, fmt.Sprintf("scanguard@test-%d", rps))
		if err != nil {
			t.Errorf("New: %v", err)
		}
		return h
	}

	h := newHandler(1000)

	// RFC 5737 documentation ranges: TEST-NET-1, TEST-NET-2, TEST-NET-3.
	docNets := []string{"192.0.2", "198.51.100", "203.0.113"}

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; ; j++ {
				select {
				case <-stop:
					return
				default:
				}
				// A FRESH source every iteration, on a clean path. A source that gets
				// banned takes the early reject branch for the rest of the run and
				// stops exercising the detector chain, which is where the notifier and
				// the geo cache are read — so reusing addresses would quietly make
				// this test cover nothing.
				//
				// Every goroutine gets its own half of one RFC 5737 documentation
				// range, so no two of them ever collide on a source.
				src := fmt.Sprintf("%s.%d:1", docNets[n/2], (n%2)*127+j%127+1)
				if j%50 == 0 {
					// Occasionally trip a ban too, so the store is written and the geo
					// cache read while the reload swaps them.
					send(h, "GET", "/wp-config.php", src, nil)
					continue
				}
				send(h, "GET", "/", src, nil)
			}
		}(i)
	}

	// Each New() with the same instance name takes the reload branch of
	// acquireRuntime, which is where the swaps happen.
	for i := 0; i < 40; i++ {
		newHandler(1000 + i)
	}
	close(stop)
	wg.Wait()
}

// The path allowlist was a rejection bypass: it returned before the ban lookup,
// so a banned source reached the backend by prefixing its probe with an
// allowlisted path. Seen in production against `^/\.well-known/acme-challenge/`
// — a source banned minutes earlier fetched eight webshell names under it, all
// proxied through. Harmless in front of a static file server; not harmless in
// front of anything that executes.
func TestAllowlistedPathIsNotAWayAroundABan(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Allowlist.Paths = []string{`^/\.well-known/acme-challenge/`}
		c.Detectors.Signatures.Enabled = true
		c.Detectors.Signatures.UseDefaults = true
	})
	const src = "203.0.113.140:1"

	if got := send(h, "GET", "/wp-login.php", src, nil).Code; got != http.StatusForbidden {
		t.Fatalf("setup: the source was not banned, got %d", got)
	}
	if got := send(h, "GET", "/.well-known/acme-challenge/webshell.php", src, nil).Code; got != http.StatusForbidden {
		t.Errorf("a banned source reached the backend through the path allowlist, got %d", got)
	}
}

// ...but the allowlist must still do its actual job: a probe-shaped path under an
// allowlisted prefix must not CAUSE a ban. Otherwise closing the bypass above
// would just move the problem, and an ACME challenge that happens to look like a
// probe would lock out the certificate client.
func TestAllowlistedPathStillPreventsABan(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Allowlist.Paths = []string{`^/\.well-known/acme-challenge/`}
		c.Detectors.Signatures.Enabled = true
		c.Detectors.Signatures.UseDefaults = true
	})
	const src = "203.0.113.141:1"

	// /wp-login.php is a signature hit anywhere else.
	if got := send(h, "GET", "/.well-known/acme-challenge/wp-login.php", src, nil).Code; got != http.StatusOK {
		t.Fatalf("an allowlisted path was blocked, got %d", got)
	}
	if got := len(registry[t.Name()].store().list(time.Now())); got != 0 {
		t.Errorf("an allowlisted path caused %d ban(s); it must cause none", got)
	}
	// And the source is still free on an ordinary path.
	if got := send(h, "GET", "/", src, nil).Code; got != http.StatusOK {
		t.Errorf("the source was banned anyway, got %d", got)
	}
}

// A source-level exemption is a statement about who the client is, so it must
// still bypass the ban list entirely — that is what makes an allowlisted CIDR a
// reliable escape hatch when a rule misfires.
func TestAllowlistedCIDRStillBypassesABan(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Allowlist.CIDRs = []string{"203.0.113.142/32"}
		c.Detectors.Signatures.Enabled = true
		c.Detectors.Signatures.UseDefaults = true
	})
	// Ban a different source, then confirm the allowlisted one is untouched even
	// after the store holds a ban.
	send(h, "GET", "/wp-login.php", "203.0.113.143:1", nil)
	if got := send(h, "GET", "/wp-login.php", "203.0.113.142:1", nil).Code; got != http.StatusOK {
		t.Errorf("an allowlisted CIDR was blocked, got %d", got)
	}
}

// A burst must cost ONE rung, not one per connection.
//
// The offence counter used to increment once per concurrent in-flight request,
// each increment emitting its own ban record. On a live deployment every source
// that ever reached offence >= 4 got there inside its first burst, in 1-6 ms —
// not one earned a 30-day ban by actually coming back — and 10 of 98 live bans
// were 30-day bans handed to a first-time offender. Escalation is meant to
// measure "came back", not "was parallel".
func TestABurstOfConcurrentProbesCountsAsOneOffence(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.Signatures.Enabled = true
		c.Detectors.Signatures.UseDefaults = true
		c.Enforcement.Escalation = []string{"1h", "24h", "168h", "720h"}
	})
	rt := registry[t.Name()]

	const conns = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			send(h, "GET", fmt.Sprintf("/wp-admin/%d.php", i), "203.0.113.150:1", nil)
		}(i)
	}
	close(start)
	wg.Wait()

	bans := rt.store().list(time.Now())
	if len(bans) != 1 {
		t.Fatalf("a %d-connection burst produced %d ban records, want 1", conns, len(bans))
	}
	// And one ban EVENT, not one per connection: the console showed sixteen bans
	// for what is a single ban.
	var banEvents int
	for _, e := range rt.events.recent(0) {
		if e.Kind == eventBan {
			banEvents++
		}
	}
	if banEvents != 1 {
		t.Errorf("a %d-connection burst emitted %d ban events, want 1", conns, banEvents)
	}
	if bans[0].Offences != 1 {
		t.Errorf("a first-time offender reached offence %d in one burst; duration %v",
			bans[0].Offences, bans[0].Expires.Sub(bans[0].Created))
	}
	// The ladder must still be intact: 1h, not something further up it.
	if d := bans[0].Expires.Sub(bans[0].Created); d < 55*time.Minute || d > 65*time.Minute {
		t.Errorf("first offence produced a %v ban, want ~1h", d)
	}
}

// The other half: a source that genuinely comes back AFTER its ban expires must
// still climb. Closing the burst race must not flatten the ladder.
func TestEscalationStillClimbsForASourceThatComesBack(t *testing.T) {
	c := newCounters(100)
	key := netip.MustParsePrefix("203.0.113.151/32")
	ladder := func(offence int) time.Duration {
		switch offence {
		case 1:
			return time.Hour
		case 2:
			return 24 * time.Hour
		default:
			return 168 * time.Hour
		}
	}
	now := time.Now()
	decay := 24 * time.Hour

	if got, _ := c.recordOffence(key, now, decay, ladder); got != 1 {
		t.Fatalf("first offence: got %d, want 1", got)
	}
	// Still inside the 1h ban: another hit is the same burst, not a new offence.
	if got, _ := c.recordOffence(key, now.Add(30*time.Minute), decay, ladder); got != 1 {
		t.Errorf("a hit inside the ban counted as a new offence: got %d, want 1", got)
	}
	// Ban expired, and it came back before the decay window closed.
	if got, _ := c.recordOffence(key, now.Add(90*time.Minute), decay, ladder); got != 2 {
		t.Errorf("a source that came back after its ban did not climb: got %d, want 2", got)
	}
}

// captureLog runs fn with this package's JSON log lines redirected into a pipe
// and returns them. os.Stdout is swapped under logMu, the lock emit writes under,
// so a janitor logging from another goroutine cannot race the swap.
func captureLog(t *testing.T, fn func()) []logLine {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	logMu.Lock()
	saved := os.Stdout
	os.Stdout = w
	logMu.Unlock()

	out := make(chan []byte)
	go func() {
		buf, _ := io.ReadAll(r)
		out <- buf
	}()
	fn()

	logMu.Lock()
	os.Stdout = saved
	logMu.Unlock()
	_ = w.Close()

	var lines []logLine
	for _, raw := range bytes.Split(<-out, []byte("\n")) {
		var l logLine
		if json.Unmarshal(raw, &l) == nil {
			lines = append(lines, l)
		}
	}
	return lines
}

// fieldsOf returns the fields of the first log line carrying msg.
func fieldsOf(lines []logLine, msg string) map[string]interface{} {
	for _, l := range lines {
		if l.Msg == msg {
			f, _ := l.Fields.(map[string]interface{})
			return f
		}
	}
	return nil
}

// The access log on a multi-site host may have no Host column, so the ban line
// itself has to say which site the ban happened on, and with what.
func TestBanLogLineNamesHostMethodAndUA(t *testing.T) {
	h := build(t, nil)
	longUA := "probe/1.0 " + strings.Repeat("x", 400)
	lines := captureLog(t, func() {
		req := httptest.NewRequest("POST", "http://shop.example.com/wp-login.php", nil)
		req.RemoteAddr = "203.0.113.90:1"
		req.Header.Set("User-Agent", longUA)
		h.ServeHTTP(httptest.NewRecorder(), req)
	})
	f := fieldsOf(lines, "banned source")
	if f == nil {
		t.Fatalf("no banned source line in %d captured lines", len(lines))
	}
	if f["host"] != "shop.example.com" || f["method"] != "POST" {
		t.Errorf("host/method = %v/%v, want shop.example.com/POST", f["host"], f["method"])
	}
	if ua, _ := f["ua"].(string); ua != truncate(longUA, 256) {
		t.Errorf("ua = %q, want the user-agent truncated to 256 bytes", ua)
	}
}

// A source cycling through user-agents is banned on the capacity-th distinct
// one; a source that keeps one is not; and a scanner naming itself is still
// reported by the user-agent detector, which runs first.
func TestUARotationBansACyclingSource(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.UARotation = UARotationConfig{Enabled: true, Capacity: 3, Leak: "60s"}
	})
	rt := registry[t.Name()]
	ua := func(s string) map[string]string { return map[string]string{"User-Agent": s} }

	for i, name := range []string{"agent-a/1", "agent-b/1"} {
		if got := send(h, "GET", "/", "203.0.113.70:1", ua(name)).Code; got != 200 {
			t.Fatalf("distinct user-agent %d got %d, want 200", i+1, got)
		}
	}
	if got := send(h, "GET", "/", "203.0.113.70:1", ua("agent-c/1")).Code; got != 403 {
		t.Fatalf("the 3rd distinct user-agent got %d, want 403", got)
	}
	b, ok := rt.store().get(key("203.0.113.70/32"), time.Now())
	if !ok || b.Detector != detectorUARotation || b.Rule != "3 distinct user-agents (leak 1m)" {
		t.Errorf("ban = %+v (found %v), want detector %q", b, ok, detectorUARotation)
	}

	for i := 0; i < 20; i++ {
		if got := send(h, "GET", "/", "203.0.113.71:1", ua("Mozilla/5.0 same")).Code; got != 200 {
			t.Fatalf("one user-agent, request %d got %d, want 200", i+1, got)
		}
	}

	send(h, "GET", "/", "203.0.113.72:1", ua("sqlmap/1.7"))
	if b, _ := rt.store().get(key("203.0.113.72/32"), time.Now()); b.Detector != detectorUserAgent {
		t.Errorf("sqlmap was banned by %q, want %q", b.Detector, detectorUserAgent)
	}
}

func withSubnet(c *Config) {
	c.Enforcement.Subnet = SubnetConfig{Enabled: true, Threshold: 3, Window: "1h", IPv4Prefix: 24, IPv6Prefix: 48}
}

// rangeBanEvent returns the ban event recorded for key, if any.
func rangeBanEvent(rt *runtime, key string) (Event, bool) {
	for _, e := range rt.events.recent(0) {
		if e.Kind == eventBan && e.Key == key {
			return e, true
		}
	}
	return Event{}, false
}

// Research scanners walk a range one address at a time, so each ban is a fresh
// first offence. Once three sources in one range are banned, the range is.
func TestSubnetEscalation(t *testing.T) {
	for _, tc := range []struct {
		name, rng, fresh string
		members          []string
	}{
		{"v4", "192.0.2.0/24", "192.0.2.99:1", []string{"192.0.2.1:1", "192.0.2.2:1", "192.0.2.3:1"}},
		{"v6", "2001:db8:1::/48", "[2001:db8:1:99::1]:1",
			[]string{"[2001:db8:1:1::1]:1", "[2001:db8:1:2::1]:1", "[2001:db8:1:3::1]:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, rt := consoleHandler(t, withSubnet)
			if got := send(h, "GET", "/", tc.fresh, nil).Code; got != 200 {
				t.Fatalf("a clean source got %d before any ban", got)
			}
			for _, m := range tc.members {
				if got := send(h, "GET", "/wp-login.php", m, nil).Code; got != 403 {
					t.Fatalf("probe from %s got %d", m, got)
				}
			}
			if got := send(h, "GET", "/", tc.fresh, nil).Code; got != 403 {
				t.Fatalf("a fresh address in %s got %d after three bans, want 403", tc.rng, got)
			}

			b, ok := rt.store().get(key(tc.rng), time.Now())
			wantRule := "3 sources in " + tc.rng + " within 1h"
			if !ok || b.Detector != detectorSubnet || b.Rule != wantRule || b.Offences != 1 {
				t.Errorf("range ban = %+v (found %v), want detector %q rule %q", b, ok, detectorSubnet, wantRule)
			}
			if e, ok := rangeBanEvent(rt, tc.rng); !ok || e.Client != "" || e.Detector != detectorSubnet {
				t.Errorf("range ban event = %+v (found %v), want one with no client", e, ok)
			}

			if rec := ruleRequestAt(t, h, http.MethodDelete, nil, "/__scanguard/api/bans?key="+tc.rng); rec.Code != 200 {
				t.Fatalf("DELETE the range returned %d: %s", rec.Code, rec.Body.String())
			}
			if n := rt.counters.offences(key(tc.rng)); n != 0 {
				t.Errorf("the range kept ladder position %d after unban", n)
			}
			if got := send(h, "GET", "/", tc.fresh, nil).Code; got != 200 {
				t.Errorf("still blocked after the range was unbanned, got %d", got)
			}
		})
	}
}

// A range that overlaps the allowlist or a trusted proxy is never banned, and
// saying so once is enough however often it trips.
func TestSubnetEscalationNeverCoversProtectedRanges(t *testing.T) {
	h, rt := consoleHandler(t, func(c *Config) {
		withSubnet(c)
		c.Allowlist.CIDRs = []string{"198.51.100.0/25"}
		c.ClientIP.TrustedProxies = []string{"203.0.113.5/32"}
	})
	lines := captureLog(t, func() {
		for i := 130; i < 136; i++ {
			send(h, "GET", "/wp-login.php", fmt.Sprintf("198.51.100.%d:1", i), nil)
		}
		for i := 10; i < 13; i++ {
			send(h, "GET", "/wp-login.php", fmt.Sprintf("203.0.113.%d:1", i), nil)
		}
	})
	for _, fresh := range []string{"198.51.100.200:1", "203.0.113.200:1"} {
		if got := send(h, "GET", "/", fresh, nil).Code; got != 200 {
			t.Errorf("%s in a protected range got %d, want 200", fresh, got)
		}
	}
	for _, b := range rt.store().list(time.Now()) {
		if b.Detector == detectorSubnet {
			t.Errorf("a protected range was banned: %+v", b)
		}
	}
	refused := 0
	for _, l := range lines {
		if l.Msg == "range escalation skipped a protected range" {
			refused++
		}
	}
	if refused != 2 {
		t.Errorf("logged %d refusals for two ranges tripping three times, want 2", refused)
	}
}

// Only automatic bans count: an operator's manual bans and the crawler "block"
// policy, which writes no ban at all, never add up to a range ban.
func TestSubnetEscalationCountsOnlyAutomaticBans(t *testing.T) {
	h, rt := consoleHandler(t, func(c *Config) {
		withSubnet(c)
		c.Detectors.UserAgent.Crawlers = crawlersBlock
	})
	for i := 1; i <= 3; i++ {
		body := map[string]string{"key": fmt.Sprintf("192.0.2.%d", i), "duration": "1h"}
		if rec := ruleRequestAt(t, h, http.MethodPost, body, "/__scanguard/api/bans"); rec.Code != 200 {
			t.Fatalf("manual ban %d returned %d: %s", i, rec.Code, rec.Body.String())
		}
	}
	for i := 1; i <= 3; i++ {
		if got := send(h, "GET", "/", fmt.Sprintf("198.51.100.%d:1", i), crawlerUA()).Code; got != 403 {
			t.Fatalf("crawler block %d got %d, want 403", i, got)
		}
	}
	for _, fresh := range []string{"192.0.2.99:1", "198.51.100.99:1"} {
		if got := send(h, "GET", "/", fresh, nil).Code; got != 200 {
			t.Errorf("%s got %d: a range was banned from bans that do not count", fresh, got)
		}
	}
	for _, b := range rt.store().list(time.Now()) {
		if b.Detector == detectorSubnet {
			t.Errorf("unexpected range ban %+v", b)
		}
	}
}

// A dry run writes the range ban to the shadow list like every other ban: it is
// reported and consulted, never enforced, and never reaches the real store.
func TestSubnetEscalationInDryRunUsesTheShadow(t *testing.T) {
	h, rt := consoleHandler(t, func(c *Config) {
		withSubnet(c)
		c.DryRun = true
	})
	for i := 1; i <= 3; i++ {
		send(h, "GET", "/wp-login.php", fmt.Sprintf("192.0.2.%d:1", i), nil)
	}
	if got := send(h, "GET", "/", "192.0.2.99:1", nil).Code; got != 200 {
		t.Fatalf("a dry run blocked %d", got)
	}
	if b, ok := rt.shadow.get(key("192.0.2.99/32"), time.Now()); !ok || b.Key != "192.0.2.0/24" || b.Detector != detectorSubnet {
		t.Errorf("shadow lookup = %+v (found %v), want the range ban", b, ok)
	}
	if n := len(rt.store().list(time.Now())); n != 0 {
		t.Errorf("the real store holds %d bans after a dry run", n)
	}
	if e, ok := rangeBanEvent(rt, "192.0.2.0/24"); !ok || !e.DryRun {
		t.Errorf("range ban event = %+v (found %v), want a dry-run one", e, ok)
	}
}

// A ban the list has lost is written again on the next detection, at the same
// rung. Three things empty the list behind the ladder's back: eviction at
// store.maxEntries, a Redis unban made on another replica, and dryRun being
// switched off after the shadow list took the ban. Before this the request was
// still refused — the detection stood — but nothing was written, logged or
// shown, and the source was re-detected on every request for the rest of its
// rung, invisibly.
func TestABanMissingFromTheListIsReissued(t *testing.T) {
	h := build(t, nil)
	rt := registry[t.Name()]
	key := netip.MustParsePrefix("203.0.113.170/32")

	if got := send(h, "GET", "/wp-login.php", "203.0.113.170:1", nil).Code; got != 403 {
		t.Fatalf("probe returned %d, want 403", got)
	}
	// The list loses the ban; the ladder still says the source is banned.
	if existed, _ := rt.store().delete(key); !existed {
		t.Fatal("the probe did not write a ban")
	}

	if got := send(h, "GET", "/wp-admin/", "203.0.113.170:1", nil).Code; got != 403 {
		t.Fatalf("second probe returned %d, want 403", got)
	}
	ban, ok := rt.store().get(key, time.Now())
	if !ok {
		t.Fatal("the ban was not written again after the list lost it")
	}
	if ban.Offences != 1 {
		t.Errorf("re-issuing the ban moved the ladder to offence %d, want 1", ban.Offences)
	}
	var banEvents int
	for _, e := range rt.events.recent(0) {
		if e.Kind == eventBan {
			banEvents++
		}
	}
	if banEvents != 2 {
		t.Errorf("%d ban events recorded, want 2: the original and the re-issue", banEvents)
	}
	// And an innocent request is now refused from the list, not from a detection.
	if got := send(h, "GET", "/", "203.0.113.170:1", nil).Code; got != 403 {
		t.Errorf("the re-issued ban is not enforced, got %d", got)
	}
}

// The burst guard must survive the re-issue. A source whose ban has gone from
// the list comes back with sixteen concurrent probes: every one of them finds
// the ladder saying "banned", banRecorded saying "written", and the list saying
// "nothing here", so without a claim each wrote its own copy of the ban and the
// re-issue was sixteen events. The first to claim re-issues; the rest stand
// down exactly as a first-time burst does.
func TestReissueDoesNotReopenTheBurstRace(t *testing.T) {
	h := build(t, nil)
	rt := registry[t.Name()]
	key := netip.MustParsePrefix("203.0.113.171/32")

	if got := send(h, "GET", "/wp-login.php", "203.0.113.171:1", nil).Code; got != 403 {
		t.Fatalf("probe returned %d, want 403", got)
	}
	if existed, _ := rt.store().delete(key); !existed {
		t.Fatal("the probe did not write a ban")
	}

	const conns = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < conns; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			send(h, "GET", fmt.Sprintf("/wp-admin/%d.php", i), "203.0.113.171:1", nil)
		}(i)
	}
	close(start)
	wg.Wait()

	if n := len(rt.store().list(time.Now())); n != 1 {
		t.Errorf("the re-issue left %d ban records, want 1", n)
	}
	var banEvents int
	for _, e := range rt.events.recent(0) {
		if e.Kind == eventBan {
			banEvents++
		}
	}
	if banEvents != 2 {
		t.Errorf("%d ban events after the original and a %d-connection re-issue burst, want 2", banEvents, conns)
	}
}

// Switching dryRun off from the console must not leave the sources the shadow
// list holds in limbo. They are not transferred — a dry-run ban is hypothetical
// by definition — but the next detection of such a source writes a real ban at
// the rung the dry run reached, instead of refusing the request silently.
func TestSwitchingOffDryRunEnforcesOnTheNextDetection(t *testing.T) {
	h := build(t, func(c *Config) { c.DryRun = true })
	rt := registry[t.Name()]
	key := netip.MustParsePrefix("203.0.113.172/32")

	if got := send(h, "GET", "/wp-login.php", "203.0.113.172:1", nil).Code; got != 200 {
		t.Fatalf("dry run returned %d, want 200", got)
	}
	if _, ok := rt.shadow.get(key, time.Now()); !ok {
		t.Fatal("the dry run did not record a shadow ban")
	}

	enforce := false
	if err := rt.setOverrides(&Overrides{Version: overridesVersion, DryRun: &enforce}, "test"); err != nil {
		t.Fatalf("switching dryRun off: %v", err)
	}

	// Nothing hypothetical became real on its own.
	if got := send(h, "GET", "/", "203.0.113.172:1", nil).Code; got != 200 {
		t.Fatalf("a shadow ban was enforced after the flip without a new detection, got %d", got)
	}
	// The next probe is detected, and this time the ban is real.
	if got := send(h, "GET", "/wp-login.php", "203.0.113.172:1", nil).Code; got != 403 {
		t.Fatalf("probe after the flip returned %d, want 403", got)
	}
	ban, ok := rt.store().get(key, time.Now())
	if !ok {
		t.Fatal("no real ban was written after dryRun was switched off")
	}
	if ban.Offences != 1 {
		t.Errorf("the real ban is at offence %d, want the dry run's rung 1", ban.Offences)
	}
	if got := send(h, "GET", "/", "203.0.113.172:1", nil).Code; got != 403 {
		t.Errorf("the real ban is not enforced, got %d", got)
	}
}

// admin.eventLogSize lives on the console's block. The rings are sized when the
// runtime is created, from whichever middleware Traefik happened to build first,
// so with the detector first the setting silently did nothing.
func TestEventLogSizeFollowsTheConsoleWhenBuiltSecond(t *testing.T) {
	name := t.Name()
	resetRuntime(name)
	defer resetRuntime(name)
	detector := CreateConfig()
	detector.InstanceName = name
	if _, err := New(context.Background(), okBackend(), detector, "detector@test"); err != nil {
		t.Fatalf("detector: %v", err)
	}
	console := CreateConfig()
	console.InstanceName = name
	console.UIMode = true
	console.Admin.Enabled = true
	console.Admin.Token = "0123456789abcdef"
	console.Admin.EventLogSize = 1200
	if _, err := New(context.Background(), okBackend(), console, "console@test"); err != nil {
		t.Fatalf("console: %v", err)
	}

	rt := registry[name]
	if got := len(rt.events.all.buf); got != 1200 {
		t.Fatalf("event ring holds %d entries, want the console's 1200", got)
	}
	for i := 0; i < 700; i++ {
		rt.events.add(Event{Kind: eventBan, Key: fmt.Sprintf("203.0.113.%d/32", i%250)})
	}
	if got := len(rt.events.recent(0)); got != 700 {
		t.Errorf("ring kept %d of 700 events, want all of them", got)
	}
}

// The crawler policy is its own switch and must work with the scanner
// user-agent detector off: it used to sit inside that detector's branch, so
// detectors.userAgent.enabled: false turned "block" and "ban" into "ignore"
// with nothing in the log.
func TestCrawlerPolicyWorksWithTheUserAgentDetectorOff(t *testing.T) {
	h := build(t, func(c *Config) {
		c.Detectors.UserAgent.Enabled = false
		c.Detectors.UserAgent.Crawlers = crawlersBlock
	})
	crawler := map[string]string{"User-Agent": "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"}
	if got := send(h, "GET", "/", "203.0.113.173:1", crawler).Code; got != http.StatusForbidden {
		t.Errorf("crawlers: block did nothing with the user-agent detector off, got %d", got)
	}
	// Proof that the detector really is off: a scanner's own user-agent passes.
	scanner := map[string]string{"User-Agent": "sqlmap/1.7#stable"}
	if got := send(h, "GET", "/", "203.0.113.174:1", scanner).Code; got != http.StatusOK {
		t.Errorf("the user-agent detector still fired while disabled, got %d", got)
	}
}

// The console is a raw string constant interpreted by whatever browser opens
// it, with no build step to catch a slip: the CSP forbids inline script, text
// goes through textContent only, and the JS stays ES5 so the constant stays a
// raw string (a template literal's backtick would end it). None of that is
// checked anywhere else.
func TestConsoleScriptKeepsItsInvariants(t *testing.T) {
	for _, bad := range []string{"innerHTML", "=>", "document.write", "eval("} {
		if strings.Contains(appJS, bad) {
			t.Errorf("app.js contains %q", bad)
		}
	}
	// Anywhere: every function body is indented, and "\nlet " saw none of them.
	if m := regexp.MustCompile(`\b(?:let|const)\s+[A-Za-z_$][\w$]*\s*[=;,]`).FindString(appJS); m != "" {
		t.Errorf("app.js declares %q; ES5 has var only", strings.TrimSpace(m))
	}
	if strings.Contains(indexHTML, "<script>") || strings.Contains(indexHTML, "onclick=") {
		t.Error("index.html carries inline script, which the CSP forbids")
	}
	for _, want := range []string{`credentials: "omit"`} {
		if strings.Contains(appJS, want) {
			t.Errorf("app.js still sends %s, which strips the browser's HTTP-auth entry behind a chained basicAuth", want)
		}
	}
}

// A scanner in front of several sites needs only a short wordlist: the same
// three names on three hosts are three distinct paths, and nine probes. With
// badPaths.perHost they are nine items.
func TestBadPathsCountPerHostWhenAsked(t *testing.T) {
	configure := func(perHost bool, capacity int) func(*Config) {
		return func(c *Config) {
			c.Detectors.Signatures.Enabled = false
			c.Detectors.BadPaths = BadPathsConfig{Enabled: true, Capacity: capacity, Leak: "60s", Statuses: []int{404}, PerHost: perHost}
		}
	}
	sweep := func(h http.Handler, remote string) {
		for _, host := range []string{"a.example", "b.example", "c.example"} {
			for _, name := range []string{"x", "y", "z"} {
				send(h, "GET", "http://"+host+"/missing/"+name+".php", remote, nil)
			}
		}
	}

	t.Run("off", func(t *testing.T) {
		h := build(t, configure(false, 9))
		sweep(h, "203.0.113.151:1")
		if got := send(h, "GET", "/", "203.0.113.151:1", nil).Code; got != 200 {
			t.Errorf("three paths on three hosts returned %d without perHost, want 200: the default changed", got)
		}
	})
	t.Run("on", func(t *testing.T) {
		h := build(t, configure(true, 9))
		sweep(h, "203.0.113.152:1")
		if got := send(h, "GET", "/", "203.0.113.152:1", nil).Code; got != 403 {
			t.Errorf("three paths on three hosts returned %d with perHost, want 403", got)
		}
	})
	// One site spelled three ways is one site.
	t.Run("spellings", func(t *testing.T) {
		h := build(t, configure(true, 3))
		for _, target := range []string{
			"http://example.com/missing/a", "http://EXAMPLE.com:8080/missing/a", "http://example.com./missing/a",
			"http://other.example/missing/a",
		} {
			send(h, "GET", target, "203.0.113.153:1", nil)
		}
		if got := send(h, "GET", "/", "203.0.113.153:1", nil).Code; got != 200 {
			t.Fatalf("case, port and trailing dot were counted as three hosts: %d", got)
		}
		send(h, "GET", "http://third.example/missing/a", "203.0.113.153:1", nil)
		if got := send(h, "GET", "/", "203.0.113.153:1", nil).Code; got != 403 {
			t.Errorf("a third host returned %d, want 403", got)
		}
	})
}

// The bucket remembers a digest of what failed, not the path: a path is as long
// as the client makes it, and the table would hold capacity-1 of them for every
// source.
func TestBadPathBucketRemembersDigests(t *testing.T) {
	for _, perHost := range []bool{false, true} {
		perHost := perHost
		t.Run(fmt.Sprintf("perHost=%v", perHost), func(t *testing.T) {
			h := build(t, func(c *Config) {
				c.Detectors.Signatures.Enabled = false
				c.Detectors.BadPaths.Statuses = []int{404}
				c.Detectors.BadPaths.PerHost = perHost
			})
			rt := registry[t.Name()]
			send(h, "GET", "/missing/"+strings.Repeat("a", 64<<10), "203.0.113.154:1", nil)

			rt.counters.mu.Lock()
			defer rt.counters.mu.Unlock()
			st := rt.counters.tbl[netip.MustParsePrefix("203.0.113.154/32")]
			if st == nil || len(st.bad.seen) != 1 {
				t.Fatalf("the failing request was not remembered: %+v", st)
			}
			for item := range st.bad.seen {
				if len(item) != 16 {
					t.Errorf("the bucket holds a %d-byte item for a 64 KiB path, want a 16-byte digest", len(item))
				}
			}
		})
	}
}

// A stale browser is banned on its first request, as a user-agent detection
// that names the pattern.
func TestStaleBrowserIsBannedAsAUserAgentDetection(t *testing.T) {
	h := build(t, func(c *Config) { c.Detectors.UserAgent.StaleBrowsers = true })
	rt := registry[t.Name()]

	ua := map[string]string{"User-Agent": "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)"}
	if got := send(h, "GET", "/", "203.0.113.170:1", ua).Code; got != 403 {
		t.Fatalf("a stale browser returned %d, want 403", got)
	}
	bans := rt.store().list(time.Now())
	if len(bans) != 1 || bans[0].Detector != detectorUserAgent || bans[0].Rule != defaultStaleBrowsers[0] {
		t.Errorf("bans = %+v, want one user-agent ban naming %q", bans, defaultStaleBrowsers[0])
	}
	modern := map[string]string{"User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0"}
	if got := send(h, "GET", "/", "203.0.113.171:1", modern).Code; got != 200 {
		t.Errorf("a current browser returned %d, want 200", got)
	}
}

// skipCounting is per router: one instance, one ban list, and one router whose
// audience shares an address. Its requests are not counted; they are still
// matched one by one, and still refused when the source is banned.
func TestSkipCountingIsPerRouterOnASharedInstance(t *testing.T) {
	resetRuntime(t.Name())
	configure := func(c *Config) {
		c.Detectors.BadPaths = BadPathsConfig{Enabled: true, Capacity: 3, Leak: "60s", Statuses: []int{404}}
		c.Detectors.BruteForce.Enabled = true
		c.Detectors.BruteForce.Capacity = 2
		c.Detectors.BruteForce.Statuses = []int{401}
		c.Detectors.BruteForce.Paths = []string{"^/login$"}
		c.Detectors.UARotation = UARotationConfig{Enabled: true, Capacity: 3, Leak: "60s"}
		c.Detectors.RateAbuse.Enabled = true
		c.Detectors.RateAbuse.RPS = 1
		c.Detectors.RateAbuse.Burst = 20
	}
	site := buildOn(t, t.Name(), "site@file", configure)
	classroom := buildOn(t, t.Name(), "classroom@file", func(c *Config) {
		configure(c)
		c.SkipCounting = true
	})
	ua := func(s string) map[string]string { return map[string]string{"User-Agent": s} }

	// A lesson's worth from one address: failing paths, failed logins, a
	// different browser at every desk, and more requests than the rate allows.
	const room = "203.0.113.190:1"
	for i := 0; i < 6; i++ {
		send(classroom, "GET", fmt.Sprintf("/missing/%d", i), room, ua("Mozilla/5.0 desk"))
		send(classroom, "POST", "/login", room, ua("Mozilla/5.0 desk"))
		send(classroom, "GET", "/", room, ua(fmt.Sprintf("Mozilla/5.0 desk-%d", i)))
		send(classroom, "GET", "/", room, ua("Mozilla/5.0 desk"))
	}
	if got := send(classroom, "GET", "/", room, ua("Mozilla/5.0 desk")).Code; got != 200 {
		t.Fatalf("the classroom was counted and banned on its own router: %d", got)
	}
	// Nothing was counted against it on the instance either: on the counting
	// router the same address starts from zero.
	send(site, "GET", "/missing/a", room, ua("Mozilla/5.0 desk"))
	send(site, "GET", "/missing/b", room, ua("Mozilla/5.0 desk"))
	if got := send(site, "GET", "/", room, ua("Mozilla/5.0 desk")).Code; got != 200 {
		t.Errorf("requests through the skipCounting router filled the shared counters: %d", got)
	}

	// The detectors that judge one request still run there, and the ban is the
	// instance's.
	if got := send(classroom, "GET", "/wp-login.php", "203.0.113.191:1", nil).Code; got != 403 {
		t.Errorf("a signature probe through the skipCounting router returned %d, want 403", got)
	}
	if got := send(site, "GET", "/", "203.0.113.191:1", nil).Code; got != 403 {
		t.Errorf("the ban from the skipCounting router is not enforced on its sibling: %d", got)
	}
	// And a ban earned by counting elsewhere is enforced on it.
	for i := 0; i < 3; i++ {
		send(site, "GET", fmt.Sprintf("/missing/%d", i), "203.0.113.192:1", nil)
	}
	if got := send(classroom, "GET", "/", "203.0.113.192:1", nil).Code; got != 403 {
		t.Errorf("a source banned on the counting router is served on the skipCounting one: %d", got)
	}
}

// Two definitions that differ only in skipCounting are one configuration, like
// two that differ only in the crawler policy: a reload must not see a change.
func TestSkipCountingIsLeftOutOfTheConfigFingerprint(t *testing.T) {
	a, b := CreateConfig(), CreateConfig()
	b.SkipCounting = true
	if configFingerprint(a) != configFingerprint(b) {
		t.Error("skipCounting changes the fingerprint, so siblings that differ in it rebuild the shared settings on every reload")
	}
}

// observeResponse is the router's own, as the README has always said: "set
// observeResponse: false on that route". It was read from the settings the
// instance shares, so of two definitions on one instance the one built last
// decided for both.
func TestObserveResponseIsTheRoutersOwn(t *testing.T) {
	for _, order := range []string{"streaming built last", "streaming built first"} {
		order := order
		t.Run(order, func(t *testing.T) {
			resetRuntime(t.Name())
			configure := func(observe bool) func(*Config) {
				return func(c *Config) {
					c.Detectors.Signatures.Enabled = false
					c.Detectors.BadPaths = BadPathsConfig{Enabled: true, Capacity: 3, Leak: "60s", Statuses: []int{404}}
					c.ObserveResponse = observe
				}
			}
			var site, streaming http.Handler
			if order == "streaming built last" {
				site = buildOn(t, t.Name(), "site@file", configure(true))
				streaming = buildOn(t, t.Name(), "streaming@file", configure(false))
			} else {
				streaming = buildOn(t, t.Name(), "streaming@file", configure(false))
				site = buildOn(t, t.Name(), "site@file", configure(true))
			}

			for i := 0; i < 5; i++ {
				send(streaming, "GET", fmt.Sprintf("/missing/%d", i), "203.0.113.195:1", nil)
			}
			if got := send(streaming, "GET", "/", "203.0.113.195:1", nil).Code; got != 200 {
				t.Errorf("the router that said observeResponse: false had its responses observed: %d", got)
			}
			for i := 0; i < 3; i++ {
				send(site, "GET", fmt.Sprintf("/missing/%d", i), "203.0.113.196:1", nil)
			}
			if got := send(site, "GET", "/", "203.0.113.196:1", nil).Code; got != 403 {
				t.Errorf("the router that observes did not ban a 404 flood: %d", got)
			}
		})
	}
}

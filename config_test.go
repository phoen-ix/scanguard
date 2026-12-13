package scanguard

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestDefaultConfigIsValid(t *testing.T) {
	if _, err := CreateConfig().parse(); err != nil {
		t.Fatalf("the default configuration must be valid: %v", err)
	}
}

func TestManifestTestDataShape(t *testing.T) {
	// The plugin catalog EXECUTES the testData block in .traefik.yml when
	// validating a submission, so a configuration matching it has to work.
	cfg := CreateConfig()
	cfg.InstanceName = "catalog-test"
	cfg.DryRun = true
	cfg.Store.Backend = "memory"
	cfg.Detectors.Honeypots.Paths = []string{"/.git/config"}
	cfg.Enforcement.Escalation = []string{"1h", "24h", "168h"}

	if _, err := cfg.parse(); err != nil {
		t.Fatalf("the manifest testData configuration must parse: %v", err)
	}
}

// Rejecting this at startup is a security control, not tidiness: honouring a
// client-IP header from an unverified peer is a remote "ban anyone" primitive.
func TestClientIPHeaderRequiresTrustedProxies(t *testing.T) {
	cfg := CreateConfig()
	cfg.ClientIP.Header = "Cf-Connecting-Ip"

	_, err := cfg.parse()
	if err == nil {
		t.Fatal("a client-IP header with no trusted proxies must be refused")
	}
	if !strings.Contains(err.Error(), "trustedProxies") {
		t.Errorf("the error should name the missing setting, got: %v", err)
	}
}

func TestAdminRequiresAuthentication(t *testing.T) {
	cfg := CreateConfig()
	cfg.Admin.Enabled = true

	if _, err := cfg.parse(); err == nil {
		t.Fatal("an admin console with neither a token nor SSO must be refused")
	}

	cfg.Admin.Token = "short"
	if _, err := cfg.parse(); err == nil {
		t.Fatal("a short admin token must be refused")
	}

	cfg.Admin.Token = "long-enough-token-here"
	if _, err := cfg.parse(); err != nil {
		t.Fatalf("a sufficient token must be accepted: %v", err)
	}

	cfg.Admin.Token = ""
	cfg.Admin.TrustForwardedUser = true
	if _, err := cfg.parse(); err != nil {
		t.Fatalf("upstream SSO must be accepted as authentication: %v", err)
	}
}

func TestUIModeImpliesAdmin(t *testing.T) {
	cfg := CreateConfig()
	cfg.UIMode = true
	if _, err := cfg.parse(); err == nil {
		t.Fatal("uiMode without a token must be refused, since it enables the console")
	}

	cfg.Admin.Token = "long-enough-token-here"
	s, err := cfg.parse()
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !s.adminEnabled {
		t.Error("uiMode must enable the admin surface")
	}
}

func TestInvalidValuesAreRejected(t *testing.T) {
	cases := map[string]func(*Config){
		"bad regular expression": func(c *Config) {
			c.Detectors.Signatures.Patterns = []string{"([unclosed"}
		},
		"bad CIDR": func(c *Config) {
			c.Allowlist.CIDRs = []string{"999.1.1.1/24"}
		},
		"bad duration": func(c *Config) {
			c.Enforcement.Decay = "one fortnight"
		},
		"bad status code": func(c *Config) {
			c.Enforcement.RejectStatus = 9000
		},
		"tarpit cap above the ceiling": func(c *Config) {
			c.Enforcement.Tarpit.MaxConcurrent = maxTarpitConcurrent + 1
		},
		"unknown store backend": func(c *Config) {
			c.Store.Backend = "postgres"
		},
		"file backend with no path": func(c *Config) {
			c.Store.Backend = "file"
			c.Store.Path = ""
		},
		"redis backend with no address": func(c *Config) {
			c.Store.Backend = "redis"
		},
		"honeypot path without a leading slash": func(c *Config) {
			c.Detectors.Honeypots.Paths = []string{"admin.php"}
		},
		"ipv4 prefix out of range": func(c *Config) {
			c.ClientIP.IPv4Prefix = 40
		},
		"webhook with no URL": func(c *Config) {
			c.Notify.Webhooks = []WebhookConfig{{}}
		},
		"webhook with a non-http URL": func(c *Config) {
			c.Notify.Webhooks = []WebhookConfig{{URL: "ftp://example.com"}}
		},
		"webhook subscribed to an event that is never delivered": func(c *Config) {
			c.Notify.Webhooks = []WebhookConfig{{URL: "https://example.com", Events: []string{"ban", "reject"}}}
		},
		"webhook with an empty event entry (a trailing comma)": func(c *Config) {
			c.Notify.Webhooks = []WebhookConfig{{URL: "https://example.com", Events: []string{"ban", ""}}}
		},
		"chat subscribed to an event that is never delivered": func(c *Config) {
			c.Notify.Chat = ChatConfig{Kind: "ntfy", URL: "https://example.com", Events: []string{"detect"}}
		},
		"unknown chat kind": func(c *Config) {
			c.Notify.Chat.Kind = "telepathy"
			c.Notify.Chat.URL = "https://example.com"
		},
		"abuseipdb without a key": func(c *Config) {
			c.Notify.AbuseIPDB.Enabled = true
		},
		"uaRotation capacity 1": func(c *Config) {
			c.Detectors.UARotation = UARotationConfig{Enabled: true, Capacity: 1}
		},
		"uaRotation capacity above the remembered set": func(c *Config) {
			c.Detectors.UARotation = UARotationConfig{Enabled: true, Capacity: maxDistinctPaths + 1}
		},
		"uaRotation leak 0": func(c *Config) {
			c.Detectors.UARotation.Leak = "0"
		},
		"subnet ipv4Prefix not wider than the ban key": func(c *Config) {
			c.Enforcement.Subnet = SubnetConfig{Enabled: true, IPv4Prefix: 32}
		},
		"subnet ipv4Prefix below /8": func(c *Config) {
			c.Enforcement.Subnet = SubnetConfig{Enabled: true, IPv4Prefix: 7}
		},
		"subnet ipv6Prefix not wider than the ban key": func(c *Config) {
			c.Enforcement.Subnet = SubnetConfig{Enabled: true, IPv6Prefix: 64}
		},
		"subnet ipv6Prefix below /16": func(c *Config) {
			c.Enforcement.Subnet = SubnetConfig{Enabled: true, IPv6Prefix: 15}
		},
		"subnet threshold 1": func(c *Config) {
			c.Enforcement.Subnet = SubnetConfig{Enabled: true, Threshold: 1}
		},
		"subnet window 0": func(c *Config) {
			c.Enforcement.Subnet.Window = "0"
		},
		"subnet window not a duration": func(c *Config) {
			c.Enforcement.Subnet.Window = "soon"
		},
		// Durations where "0" does not mean "never" but "broken".
		"redis timeout 0 (every command would time out at once)": func(c *Config) {
			c.Store.Backend = "redis"
			c.Store.Redis.Address = "127.0.0.1:6379"
			c.Store.Redis.Timeout = "0"
		},
		"abuseipdb cacheTTL 0 (every score stale on arrival)": func(c *Config) {
			c.Notify.AbuseIPDB.CacheTTL = "0"
		},
		"geo cacheTTL 0": func(c *Config) {
			c.Geo.CacheTTL = "0"
		},
		"tarpit enabled with delay 0": func(c *Config) {
			c.Enforcement.Tarpit = TarpitConfig{Enabled: true, Delay: "0"}
		},
		"reject status 1xx (the body would go out as 200)": func(c *Config) {
			c.Enforcement.RejectStatus = 103
		},
		"badPaths capacity above the remembered set": func(c *Config) {
			c.Detectors.BadPaths.Capacity = maxDistinctPaths + 1
		},
		"webhook with a method that carries no body": func(c *Config) {
			c.Notify.Webhooks = []WebhookConfig{{URL: "https://example.com", Method: "GET"}}
		},
		"chat with a non-http URL": func(c *Config) {
			c.Notify.Chat = ChatConfig{Kind: "slack", URL: "hooks.slack.com/services/x"}
		},
		"abuseipdb minConfidence above 100": func(c *Config) {
			c.Notify.AbuseIPDB.MinConfidence = 101
		},
		"redis keyPrefix with glob characters": func(c *Config) {
			c.Store.Backend = "redis"
			c.Store.Redis.Address = "127.0.0.1:6379"
			c.Store.Redis.KeyPrefix = "sg[prod]:"
		},
		"payload maxBodyBytes above the ceiling": func(c *Config) {
			c.Detectors.Payload.MaxBodyBytes = maxPayloadBodyBytes + 1
		},
		"eventLogSize above the ceiling": func(c *Config) {
			c.Admin.EventLogSize = maxEventLogSize + 1
		},
		"rate abuse enabled with rps 0": func(c *Config) {
			c.Detectors.RateAbuse = RateAbuseConfig{Enabled: true}
		},
		"signatures enabled with no patterns": func(c *Config) {
			c.Detectors.Signatures = SignatureConfig{Enabled: true}
		},
		"payload enabled with no patterns": func(c *Config) {
			c.Detectors.Payload = PayloadConfig{Enabled: true}
		},
		"admin token shorter than 16": func(c *Config) {
			c.Admin = AdminConfig{Enabled: true, Token: "short"}
		},
		"admin pathPrefix without a slash": func(c *Config) {
			c.Admin.PathPrefix = "console"
		},
		"badPaths leak 0": func(c *Config) {
			c.Detectors.BadPaths.Leak = "0"
		},
		"bruteForce window 0": func(c *Config) {
			c.Detectors.BruteForce.Window = "0"
		},
		"unsupported geo provider": func(c *Config) {
			c.Geo = GeoConfig{Enabled: true, Provider: "maxmind"}
		},
		"chat kind without a url": func(c *Config) {
			c.Notify.Chat = ChatConfig{Kind: "slack"}
		},
		"ipv6Prefix out of range": func(c *Config) {
			c.ClientIP.IPv6Prefix = 8
		},
		"retireAfter not a duration": func(c *Config) {
			c.RetireAfter = "later"
		},
		"geo endpoint that is not a URL": func(c *Config) {
			c.Geo.Endpoint = "ip-api.com"
		},
		"abuseipdb endpoint that is not a URL": func(c *Config) {
			c.Notify.AbuseIPDB.Endpoint = "ftp://api.abuseipdb.com"
		},
	}

	for name, mutate := range cases {
		cfg := CreateConfig()
		mutate(cfg)
		if _, err := cfg.parse(); err == nil {
			t.Errorf("%s: expected the configuration to be refused", name)
		}
	}
}

// The values the new refusals sit next to must still be accepted: the
// defaults, a disabled tarpit with delay 0, the top of each range.
func TestValidationBoundariesAreAccepted(t *testing.T) {
	cases := map[string]func(*Config){
		"tarpit disabled with delay 0":  func(c *Config) { c.Enforcement.Tarpit.Delay = "0" },
		"reject status 200":             func(c *Config) { c.Enforcement.RejectStatus = 200 },
		"reject status 599":             func(c *Config) { c.Enforcement.RejectStatus = 599 },
		"badPaths capacity at the cap":  func(c *Config) { c.Detectors.BadPaths.Capacity = maxDistinctPaths },
		"webhook PUT":                   func(c *Config) { c.Notify.Webhooks = []WebhookConfig{{URL: "https://example.com", Method: "put"}} },
		"minConfidence 100":             func(c *Config) { c.Notify.AbuseIPDB.MinConfidence = 100 },
		"minConfidence 0 means default": func(c *Config) { c.Notify.AbuseIPDB.MinConfidence = 0 },
		"maxBodyBytes at the ceiling":   func(c *Config) { c.Detectors.Payload.MaxBodyBytes = maxPayloadBodyBytes },
		"eventLogSize at the ceiling":   func(c *Config) { c.Admin.EventLogSize = maxEventLogSize },
		"redis keyPrefix with a colon and a dash": func(c *Config) {
			c.Store.Backend = "redis"
			c.Store.Redis.Address = "127.0.0.1:1"
			c.Store.Redis.KeyPrefix = "sg-prod:"
			c.Store.FailOpen = true
		},
	}
	for name, mutate := range cases {
		cfg := CreateConfig()
		mutate(cfg)
		if _, err := cfg.parse(); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

func TestParseDurationAcceptsPermanent(t *testing.T) {
	for _, raw := range []string{"0", "never", "permanent", "forever", "PERMANENT"} {
		got, err := parseDuration("test", raw, time.Hour)
		if err != nil {
			t.Errorf("%q: %v", raw, err)
			continue
		}
		if got != permanent {
			t.Errorf("%q = %v, want permanent", raw, got)
		}
	}

	if got, _ := parseDuration("test", "", 42*time.Second); got != 42*time.Second {
		t.Errorf("an empty duration must fall back to the default, got %v", got)
	}
	if _, err := parseDuration("test", "-5m", 0); err == nil {
		t.Error("a negative duration must be refused")
	}
}

func TestParsePrefixesAcceptsBareAddresses(t *testing.T) {
	got, err := parsePrefixes("test", []string{"10.0.0.0/8", "1.2.3.4", "2001:db8::1", ""})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := []string{"10.0.0.0/8", "1.2.3.4/32", "2001:db8::1/128"}
	if len(got) != len(want) {
		t.Fatalf("got %d prefixes, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("prefix %d = %s, want %s", i, got[i], want[i])
		}
	}
}

// needsResponse decides whether the ResponseWriter is wrapped at all, which is
// what keeps the Flusher/Hijacker risk off routes that do not need it.
func TestNeedsResponseTracksDetectors(t *testing.T) {
	cfg := CreateConfig()
	cfg.Detectors.BadPaths.Enabled = false
	cfg.Detectors.BruteForce.Enabled = false
	s, err := cfg.parse()
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if s.needsResponse {
		t.Error("with no response-status detector enabled, the writer must not be wrapped")
	}

	cfg.Detectors.BadPaths.Enabled = true
	if s, _ = cfg.parse(); !s.needsResponse {
		t.Error("badPaths requires response observation")
	}
}

func TestDefaultRulesCompile(t *testing.T) {
	s := mustSettings(t, nil)

	if s.sigMatcher.size() < 30 {
		t.Errorf("only %d default signatures compiled", s.sigMatcher.size())
	}
	if s.uaMatcher.size() < 15 {
		t.Errorf("only %d default user-agent patterns compiled", s.uaMatcher.size())
	}

	// Spot-check that the defaults actually catch what they claim to.
	for _, path := range []string{
		"/wp-login.php", "/.env", "/.git/config", "/phpmyadmin/",
		"/vendor/phpunit/phpunit/src/util/php/eval-stdin.php", "/actuator/env",
	} {
		if !s.sigMatcher.match(path) {
			t.Errorf("default signatures do not match %s", path)
		}
	}
	// ...and that they do not catch ordinary traffic.
	for _, path := range []string{
		"/", "/index.html", "/api/v1/users", "/static/app.css",
		"/admin", "/login", "/health", "/.well-known/acme-challenge/xyz",
	} {
		if s.sigMatcher.match(path) {
			t.Errorf("default signatures falsely match %s — that is a self-inflicted outage", path)
		}
	}
}

// The default rules are written lower case (CLAUDE.md): matching is
// case-insensitive, and a mixed-case entry suggests otherwise to the next
// person who edits it. Escapes such as \S and \B are upper case by design.
func TestDefaultRulesAreLowerCase(t *testing.T) {
	escape := regexp.MustCompile(`\\.`)
	for _, list := range [][]string{defaultSignatures, defaultUserAgents, defaultStaleBrowsers, defaultCrawlers, defaultPayloadPatterns} {
		for _, p := range list {
			if bare := escape.ReplaceAllString(p, ""); bare != strings.ToLower(bare) {
				t.Errorf("default rule %q is not lower case", p)
			}
		}
	}
}

func TestDefaultUserAgentsAvoidLegitimateClients(t *testing.T) {
	s := mustSettings(t, nil)

	for _, ua := range []string{"nikto/2.5", "sqlmap/1.7#stable", "Nuclei - Open-source project"} {
		if !s.uaMatcher.match(ua) {
			t.Errorf("default user-agents do not match %q", ua)
		}
	}
	// Generic HTTP clients are used overwhelmingly by legitimate automation.
	for _, ua := range []string{
		"curl/8.5.0", "python-requests/2.31", "Go-http-client/1.1", "Wget/1.21",
		"Mozilla/5.0 (Macintosh) Safari/605.1", "UptimeRobot/2.0",
	} {
		if s.uaMatcher.match(ua) {
			t.Errorf("default user-agents falsely match %q", ua)
		}
	}
}

// The rules added from nine days of live traffic, each with the shape of probe
// it was derived from and the legitimate traffic it must not touch.
func TestRulesAddedFromMeasuredTraffic(t *testing.T) {
	s := mustSettings(t, nil)

	for _, path := range []string{
		"/.s3cfg", "/.boto", "/.netrc", "/.gitconfig", "/.terraform.tfstate",
		"/.docker/config.json", "/.terraform/credentials.tfrc.json",
		"/application.properties", "/config/application.yml", "/bootstrap.yaml",
		"/appsettings.json", "/appsettings.production.json",
		"/wp-config.php.bak", "/wp-config.old", "/wp-config.php.save",
		"/rclone.conf", "/storage/logs/laravel.log",
		"/_ignition/health-check", "/debug/pprof/", "/debug/pprof/heap",
		"/bin/sh", "/@vite/env",
		// Traversal in both separators and both encodings. Go decodes %5C into a
		// backslash in URL.Path, so the decoded form is what the detector normally
		// sees — but the encoded forms must match too, because Traefik can be told
		// to preserve them and the payload copy of this pattern reads RawQuery,
		// which is never decoded. The old `(?:\.\./){2,}` matched only the first.
		// Behind Traefik's default sanitizePath the first never reaches the plugin
		// (it arrives resolved, as /etc/passwd); the backslash, %5C and %2F forms do.
		"/../../../etc/passwd",
		"/..\\..\\..\\windows/win.ini",
		`/..%5C..%5C..%5Cvar/log/apache2/access.log`,
		"/%2e%2e%2f%2e%2e%2fetc/passwd",
		`/..%2f..%2fetc/passwd`,
	} {
		if !s.sigMatcher.match(path) {
			t.Errorf("default signatures do not match %s", path)
		}
	}

	// Legitimate paths these could plausibly have caught. /settings.json and
	// /config.json are ordinary SPA endpoints, /debug is a real route name, and
	// the rest are stock endpoints of widely deployed PHP applications — the
	// shapes most likely to collide with a rule aimed at a probe.
	for _, path := range []string{
		"/settings.json", "/config.json", "/manifest.json", "/site.webmanifest",
		"/debug", "/debugger", "/bin", "/binaries/tool.tar.gz",
		"/apps/richdocuments/settings/fonts.json", "/remote.php/dav/files/admin/x",
		"/ocs/v2.php/apps/notifications", "/index.php/204", "/status.php",
		"/login.php", "/open.php", "/view.php", "/account.php",
		"/assets/index-abc123.js", "/locales/en/game.json", "/sprites/player.png",
		"/wp-config-sample-guide/", "/docs/application.properties.md",
	} {
		if s.sigMatcher.match(path) {
			t.Errorf("default signatures falsely match %s — that is a self-inflicted outage", path)
		}
	}

	// A Chrome user-agent with neither AppleWebKit nor Safari cannot come from
	// Chrome. Every source sending it on the deployment this was derived from was
	// a credential prober on a hosting range.
	for _, ua := range []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
		"Mozilla/5.0 (X11; Linux x86_64) Chrome/119.0",
	} {
		if !s.uaMatcher.match(ua) {
			t.Errorf("default user-agents do not match the forged Chrome string %q", ua)
		}
	}
	// Real browsers and crawlers must survive it. These are verbatim strings from
	// live traffic; the forged one differs only by the missing tokens.
	for _, ua := range []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Mobile Safari/537.36",
	} {
		if s.uaMatcher.match(ua) {
			t.Errorf("default user-agents falsely match a real client: %q", ua)
		}
	}

	// The same string cut off after the WebKit token, verbatim from the traffic
	// the rule was derived from: no browser stops there.
	for _, ua := range []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
	} {
		if !s.uaMatcher.match(ua) {
			t.Errorf("default user-agents do not match the truncated browser string %q", ua)
		}
	}
	// Bytespider's own string ends the same way and it is a crawler, so the
	// crawler policy decides about it. Headless Chrome goes on past the token.
	for _, ua := range []string{
		"Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com) AppleWebKit/537.36",
		"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36",
	} {
		if s.uaMatcher.match(ua) {
			t.Errorf("default user-agents falsely match %q", ua)
		}
	}

	// The crawler list must never contain a search engine — the curation promise
	// that makes `crawlers: ban` safe to offer at all.
	for _, ua := range []string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
		"Mozilla/5.0 (compatible; DuckDuckBot/1.1; +http://duckduckgo.com/duckduckbot.html)",
		"Mozilla/5.0 (compatible; Applebot/0.1; +http://www.apple.com/go/applebot)",
		"Mozilla/5.0 (compatible; YandexBot/3.0; +http://yandex.com/bots)",
		"Mozilla/5.0 (compatible; Baiduspider/2.0; +http://www.baidu.com/search/spider.html)",
	} {
		if s.crawlerMatcher.match(ua) {
			t.Errorf("the SEO crawler list matches a search engine: %q", ua)
		}
	}
	for _, ua := range []string{
		"Mozilla/5.0 (compatible; MJ12bot/v1.4.8; http://mj12bot.com/)",
		"Mozilla/5.0 (compatible; Bytespider; spider-feedback@bytedance.com)",
	} {
		if !s.crawlerMatcher.match(ua) {
			t.Errorf("the SEO crawler list does not match %q", ua)
		}
	}
}

// The rules added from 15 days of omm traffic, each with the shape of probe it
// was derived from and the legitimate traffic it must not touch.
func TestRulesAddedFromOmmTraffic(t *testing.T) {
	s := mustSettings(t, nil)

	for _, path := range []string{
		"/phpinfo.php", "/php_info.php", "/PHP-Info.php", "/wp-content/x.php",
		"/wp-content/plugins/akismet/readme.txt", "/wp-content/themes/t/changelog.txt",
	} {
		if !s.sigMatcher.match(path) {
			t.Errorf("default signatures do not match %s", path)
		}
	}
	for _, path := range []string{
		"/wp-content/uploads/2024/a.jpg", "/wp-content/plugins/x/style.css",
		"/readme.txt", "/docs/phpinfo.php.md", "/phpinfo",
	} {
		if s.sigMatcher.match(path) {
			t.Errorf("default signatures falsely match %s — that is a self-inflicted outage", path)
		}
	}

	for _, ua := range []string{
		"WP-Safe-Scanner/1.0", "authorized-exposure-audit/6", "header-probe/2.0",
		"osint-scanner/1.0", "Go Web Pentest Tool", "vuln_scanner/3.1.0",
		"zmap-proxy-probe/1.0", "Mozilla/5.0 (compatible; Keydrop.io; +https://onlyscans.com)",
		"odin-scanner/0.4", "gitlab-regex-rce-scanner/1.1", "research-scan/1.0",
		"wp-cve-2026-87902-validator/1.0",
	} {
		if !s.uaMatcher.match(ua) {
			t.Errorf("default user-agents do not match %q", ua)
		}
	}
	// Mail link-safety scanners fetch the links in ticket emails, so neither they
	// nor anything else saying just "scanner" may match.
	for _, ua := range []string{
		"Barracuda Sentinel (EE)", "research-scanner/1",
		"Mozilla/5.0 (compatible; link scanner; +https://example.com/bot)",
	} {
		if s.uaMatcher.match(ua) {
			t.Errorf("default user-agents falsely match %q", ua)
		}
	}
}

// Development surfaces no production deployment serves, added from eight days of
// live traffic: Symfony's dev front controller and profiler, and the ownCloud
// graphapi phpinfo page (CVE-2023-49103).
func TestDevSurfaceSignaturesAreCovered(t *testing.T) {
	s := mustSettings(t, nil)

	for _, path := range []string{
		"/app_dev.php", "/app_dev.php/_profiler/open", "/_profiler/phpinfo", "/_profiler/",
		"/_profiler", "/apps/graphapi/vendor/microsoft/microsoft-graph/tests/GetPhpInfo.php/.css",
		"/owncloud/apps/graphapi/vendor/microsoft/microsoft-graph/tests/GetPhpInfo.php",
	} {
		if !s.sigMatcher.match(path) {
			t.Errorf("default signatures do not match %s", path)
		}
	}
	for _, path := range []string{
		"/app.php", "/app_dev.phpx", "/profiler", "/_profilers", "/api/profiler/open",
		"/vendor/microsoft/microsoft-graph/tests/other.php",
	} {
		if s.sigMatcher.match(path) {
			t.Errorf("default signatures falsely match %s", path)
		}
	}
}

// The rest of the credential and configuration wordlists, added from 14 days of
// live traffic. Most are anchored to the webroot: the must-not list is what a
// code-hosting site serves from under a repository, and a reader there has to
// stay unbanned.
func TestConfigFileSignaturesAreCovered(t *testing.T) {
	s := mustSettings(t, nil)

	for _, path := range []string{
		"/.env~", "/.env-sample", "/.env_backup", "/backend/.env-example",
		"/.git/packed-refs", "/.git/ORIG_HEAD", "/.git/FETCH_HEAD", "/.git/COMMIT_EDITMSG",
		"/.git/refs/heads/main", "/.git/logs/refs/heads/master", "/.git/info/refs", "/.git/description",
		"/.hg/hgrc", "/.idea/dataSources.xml", "/.config/gh/hosts.yml", "/.config/llm/credentials",
		"/.kube/config", "/.cursor/mcp.json", "/.continue/config.json", "/.codex/auth.json",
		"/.gemini/settings.json", "/.azure/accessTokens.json", "/.cargo/credentials.toml",
		"/.vscode/settings.json", "/.pypirc", "/.pgpass", "/.my.cnf", "/.dockercfg", "/.htaccess", "/.gitmodules",
		"/docker-compose.yml", "/docker-compose.override.yml", "/compose.yaml",
		"/Jenkinsfile", "/bitbucket-pipelines.yml", "/azure-pipelines.yml", "/.drone.yml", "/.appveyor.yml", "/ansible.cfg",
		"/terraform.tfstate", "/terraform.tfstate.backup", "/terraform.tfvars", "/.terraform/terraform.tfstate",
		"/config.env", "/sendgrid.env", "/config/master.key", "/app/config/parameters.yml", "/parameters.yaml",
		"/settings.py", "/app/settings.py", "/app/etc/env.php", "/app/etc/local.xml", "/app/etc/local.xml.additional",
		"/sites/default/settings.php", "/web.config", "/client_secrets.json", "/client_secret.json",
		"/config.php.bak", "/configuration.php.old", "/wp-content/debug.log", "/elmah.axd", "/trace.axd",
		"/server-info", "/debug/default/view", "/actions/debug/default/toolbar",
		"/actuator/configprops", "/actuator/beans", "/litellm.yaml", "/litellm/config.yaml",
	} {
		if !s.sigMatcher.match(path) {
			t.Errorf("default signatures do not match %s", path)
		}
	}
	for _, path := range []string{
		"/environment", "/.envrc", "/docs/example.env",
		"/owner/repo.git/info/refs", "/owner/repo.git/HEAD",
		"/owner/repo/src/branch/main/docker-compose.yml", "/owner/repo/src/branch/main/.vscode/settings.json",
		"/owner/repo/src/branch/main/.cursor/rules", "/owner/repo/raw/branch/main/terraform.tfvars",
		"/owner/repo/src/branch/main/web.config", "/owner/repo/src/branch/main/Jenkinsfile",
		"/owner/repo/src/branch/main/.gitmodules", "/owner/repo/src/branch/main/settings.py",
		"/api/server-info", "/blog/phpinfo", "/sites/default/default.settings.php",
		"/app/etc/local.xml.template", "/config.php.dist", "/parameters.yml.dist",
		"/debug/default/viewer", "/actuator/health", "/compose", "/jenkins", "/config/master.keys",
	} {
		if s.sigMatcher.match(path) {
			t.Errorf("default signatures falsely match %s", path)
		}
	}
}

// One more credential file and three server fingerprints, added from 14 days of
// live traffic. None was answered by a real service, and each is the opening
// request of a sweep for one product.
func TestServerFingerprintSignaturesAreCovered(t *testing.T) {
	s := mustSettings(t, nil)

	for _, path := range []string{
		"/secret.json", "/secret.yaml", "/secret.yml", "/secret.txt",
		"/remote/logincheck", "/_all_dbs",
		"/Bin/ScreenConnect.ClientSetup.msi", "/bin/screenconnect.clientsetup.exe",
	} {
		if !s.sigMatcher.match(path) {
			t.Errorf("default signatures do not match %s", path)
		}
	}
	for _, path := range []string{
		// A repository's own Kubernetes manifest on a code-hosting site.
		"/owner/repo/src/branch/main/k8s/secret.yaml", "/owner/repo/raw/branch/main/secret.json",
		"/secret", "/secret.html", "/secrets-management", "/api/secret.jsonp",
		"/remote/login", "/remote/logincheckout",
		"/db/_all_dbs", "/_all_dbs/x", "/_all_docs",
		"/bin/screenconnect", "/downloads/screenconnect-guide.pdf",
	} {
		if s.sigMatcher.match(path) {
			t.Errorf("default signatures falsely match %s", path)
		}
	}
}

// detectors.userAgent.staleBrowsers: off unless asked for, and when on it must
// leave alone everything that still exists. The strings are verbatim from the
// campaign it was derived from and from current clients.
func TestStaleBrowsersAreOptIn(t *testing.T) {
	stale := []string{
		"Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)",
		"Mozilla/4.0 (compatible; MSIE 6.0b; Windows 98)",
		"Mozilla/4.0 (compatible; MSIE 7.0; AOL 9.0; Windows NT 5.1; GTB5; .NET CLR 1.1.4322)",
		"Mozilla/4.0 (compatible; MSIE 6.0; America Online Browser 1.1; Windows NT 5.1)",
		"Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.0; Trident/4.0; Acoo Browser; SLCC1)",
		"Mozilla/5.0 (Macintosh; U; PPC Mac OS X Mach-O; en-US; rv:1.7.8) Gecko/20050511 Firefox/1.0.4",
		"Mozilla/5.0 (Macintosh; U; Intel Mac OS X; en) AppleWebKit/418.9 (KHTML, like Gecko) Safari/419.3",
		"Mozilla/5.0 (Windows; U; Windows NT 5.1; en-US; rv:1.8.1) Gecko/20061010 Firefox/2.0",
		"Mozilla/5.0 (X11; U; Linux; nb-NO) AppleWebKit/523.15 (KHTML, like Gecko, Safari/419.3) Arora/0.3",
		"Mozilla/5.0 (X11; U; Linux i686; en-US; rv:1.8.1.1) Gecko/20061205 Iceweasel/2.0.0.1",
		"Mozilla/5.0 (BeOS; U; BeOS BePC; en-US; rv:1.8.1.7) Gecko/20070917 BonEcho/2.0.0.7",
	}
	real := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
		"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"curl/8.5.0",
		// The U token is alive on Android, and on the Kindle.
		"Mozilla/5.0 (Linux; U; Android 13; en-us; SM-A546B Build/TP1A.220624.014) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/110.0.0.0 Mobile Safari/537.36",
		"Dalvik/2.1.0 (Linux; U; Android 14; Pixel 8 Build/UQ1A.240105.004)",
		"Mozilla/5.0 (X11; U; Linux armv7l like Android; en-us) AppleWebKit/531.2+ (KHTML, like Gecko) Version/5.0 Safari/533.2+ Kindle/3.0+",
		// IE 11 in compatibility view, and the Windows components built on it.
		"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.1; WOW64; Trident/7.0; SLCC2; .NET CLR 2.0.50727)",
		"Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; Win64; x64; Trident/7.0; .NET4.0C; .NET4.0E; Microsoft Outlook 16.0.5134)",
		"Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko",
		// Old machines running a browser that does speak TLS 1.2.
		"Mozilla/5.0 (Windows NT 5.1; rv:52.0) Gecko/20100101 Firefox/52.0",
		"Mozilla/5.0 (Macintosh; PPC Mac OS X 10.4; rv:45.0) Gecko/20100101 Firefox/45.0 TenFourFox/7450",
	}

	off := mustSettings(t, nil)
	for _, ua := range stale {
		if off.uaMatcher.match(ua) {
			t.Errorf("matched with staleBrowsers off, so it is not opt-in: %q", ua)
		}
	}

	on := mustSettings(t, func(c *Config) { c.Detectors.UserAgent.StaleBrowsers = true })
	for _, ua := range stale {
		if !on.uaMatcher.match(ua) {
			t.Errorf("staleBrowsers does not match %q", ua)
		}
	}
	for _, ua := range real {
		if on.uaMatcher.match(ua) {
			t.Errorf("staleBrowsers falsely matches a client that exists: %q", ua)
		}
	}
	if !on.uaMatcher.match("sqlmap/1.7") {
		t.Error("staleBrowsers replaced the built-in patterns instead of adding to them")
	}

	// Independent of useDefaults: the list alone.
	alone := mustSettings(t, func(c *Config) {
		c.Detectors.UserAgent.UseDefaults = false
		c.Detectors.UserAgent.StaleBrowsers = true
	})
	if got := alone.uaMatcher.size(); got != len(defaultStaleBrowsers) {
		t.Errorf("staleBrowsers without useDefaults compiled %d patterns, want %d", got, len(defaultStaleBrowsers))
	}
}

// The opt-in features ship off, with the defaults the README documents, and range
// widths are not validated while range escalation is off: a deployment that
// already keys bans at /24 must keep starting.
func TestSubnetAndUARotationDefaults(t *testing.T) {
	c := CreateConfig()
	if got, want := c.Enforcement.Subnet, (SubnetConfig{IPv4Prefix: 24, IPv6Prefix: 48, Threshold: 5, Window: "24h"}); got != want {
		t.Errorf("subnet defaults = %+v, want %+v", got, want)
	}
	if got, want := c.Detectors.UARotation, (UARotationConfig{Capacity: 8, Leak: "60s"}); got != want {
		t.Errorf("uaRotation defaults = %+v, want %+v", got, want)
	}

	c.ClientIP.IPv4Prefix = 24
	s, err := c.parse()
	if err != nil {
		t.Fatalf("subnet off with clientIP.ipv4Prefix 24 was refused: %v", err)
	}
	if s.subnet.Enabled || s.uaRot.Enabled || s.subnetWindow != 24*time.Hour || s.uaRotLeak != time.Minute {
		t.Errorf("parsed subnet=%+v window=%s uaRot=%+v leak=%s", s.subnet, s.subnetWindow, s.uaRot, s.uaRotLeak)
	}
}

// The README says how many built-in rules there are; the lists are in
// rules_default.go, and a count kept by hand drifts.
func TestReadmeCountsTheBuiltInRules(t *testing.T) {
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("| %d curated paths", len(defaultSignatures)),
		fmt.Sprintf("added to the %d built-ins", len(defaultCrawlers)),
	} {
		if !strings.Contains(string(b), want) {
			t.Errorf("README.md does not say %q", want)
		}
	}
}

// The harness tokens are written out in the e2e suite, the scripts and CI; each
// copy has to be the one the harness configures.
func TestHarnessTokensAreOneValue(t *testing.T) {
	for config, re := range map[string]*regexp.Regexp{
		"examples/dynamic/scanguard.yml":     regexp.MustCompile(`dev-token-[\w-]+`),
		"e2e/fixtures/replicas/replicas.yml": regexp.MustCompile(`e2e-redis-token-[\w-]+`),
	} {
		b, err := os.ReadFile(config)
		if err != nil {
			t.Fatal(err)
		}
		want := re.FindString(string(b))
		copies := 0
		for _, glob := range []string{"e2e/*/*.ts", "examples/*.sh", "scripts/*.sh", ".github/workflows/*.yml", "README.md", "CLAUDE.md"} {
			files, _ := filepath.Glob(glob)
			for _, f := range files {
				b, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				for _, got := range re.FindAllString(string(b), -1) {
					copies++
					if got != want {
						t.Errorf("%s has %s, but %s configures %s", f, got, config, want)
					}
				}
			}
		}
		if want == "" || copies < 3 {
			t.Errorf("%s: token %q, %d copies found; is the pattern still right?", config, want, copies)
		}
	}
}

package scanguard

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Traefik decodes plugin configuration with mapstructure using WeaklyTypedInput
// and a StringToSliceHookFunc(","). It has no hook for time.Duration, so every
// duration on the wire is a string ("1h", "10s", "0" for "never expires") and is
// parsed into its typed counterpart by (*Config).parse.

// Config is the plugin configuration as it appears in Traefik dynamic configuration.
type Config struct {
	// Enabled turns the whole middleware into a pass-through when false.
	Enabled bool `json:"enabled,omitempty"`
	// InstanceName keys the process-global state. Two middleware definitions sharing
	// an InstanceName share counters and bans; different names are fully isolated.
	InstanceName string `json:"instanceName,omitempty"`
	// RetireAfter retires an instance that Traefik's configuration no longer
	// contains. Traefik has no hook for "this middleware was removed": a reload
	// simply stops calling New for it, and its runtime used to live on — janitor,
	// snapshot writes and all — for the life of the process. An instance is
	// retired when the latest reload did not rebuild it AND it has served no
	// request for this long. "0" never retires.
	RetireAfter string `json:"retireAfter,omitempty"`
	// DryRun detects and logs but never blocks. Start here when rolling out.
	DryRun bool `json:"dryRun,omitempty"`
	// ObserveResponse wraps the ResponseWriter so response-status detectors
	// (badPaths, bruteForce) can see what the backend returned. Turn this OFF on
	// routes carrying WebSockets, SSE or gRPC streaming.
	ObserveResponse bool `json:"observeResponse,omitempty"`
	// UIMode makes this middleware instance serve ONLY the admin UI. It never calls
	// next, so attach it to a dedicated router pointing at noop@internal.
	UIMode bool `json:"uiMode,omitempty"`
	// SkipCounting turns the COUNTING detectors off for the requests that pass
	// through this middleware definition, and leaves the rest on.
	//
	// It is a property of the router, like the crawler policy: two definitions
	// share an instanceName, and with it one ban list, and one of them says
	// skipCounting. Requests through that one are still refused when the source
	// is banned, and still matched against signatures, honeypots, user-agents
	// and payloads. They are not counted: no distinct failing paths, no
	// authentication failures, no user-agent rotation, no request rate.
	//
	// The counting detectors key on the source address, and behind some routers
	// one address is many people: a classroom, an office, a CGNAT. Twenty-five
	// pupils logging in at the start of a lesson are five failed passwords
	// within a minute and a dozen user-agents from one address, and the ban that
	// follows locks out the room. The detectors that judge a single request have
	// no such problem. Nobody in that room asks for /.env by accident.
	SkipCounting bool `json:"skipCounting,omitempty"`

	Store       StoreConfig       `json:"store,omitempty"`
	ClientIP    ClientIPConfig    `json:"clientIP,omitempty"`
	Allowlist   AllowlistConfig   `json:"allowlist,omitempty"`
	Detectors   DetectorsConfig   `json:"detectors,omitempty"`
	Enforcement EnforcementConfig `json:"enforcement,omitempty"`
	Notify      NotifyConfig      `json:"notify,omitempty"`
	Geo         GeoConfig         `json:"geo,omitempty"`
	Admin       AdminConfig       `json:"admin,omitempty"`
}

// StoreConfig selects and configures the state backend.
type StoreConfig struct {
	// Backend is one of "memory", "file" or "redis".
	Backend string `json:"backend,omitempty"`
	// Path is the JSON snapshot location for the "file" backend.
	Path string `json:"path,omitempty"`
	// SnapshotInterval is the janitor period, 30s at the least: expired bans are
	// swept, the file snapshot is written if anything changed, and a Redis store
	// is refreshed. A ban-list change is also written at once; counter updates
	// never trigger a write, or a 404 flood would rewrite the file thousands of
	// times a second.
	SnapshotInterval string `json:"snapshotInterval,omitempty"`
	// FlushDebounce batches the file backend's change-triggered snapshot
	// writes: bans within this long of each other share one write. Each write
	// marshals the whole ban table (127 ms at 50,000 bans), and a scan issues a
	// ban per source. "0" writes on every ban. A crash inside the window loses
	// those bans; each costs one re-detection. Manual bans, unbans and rule
	// edits are still written at once.
	FlushDebounce string `json:"flushDebounce,omitempty"`
	// FailOpen decides what happens when the backend is unusable — Redis
	// unreachable, or the file backend's directory unwritable and its snapshot
	// unreadable. True carries on without persistence and logs a warning; false
	// makes it a startup error. Fail-closed on a Redis blip takes the whole site
	// down, so this defaults to true.
	//
	// Set it false where losing the ban list silently is worse than not starting:
	// a container whose state volume failed to mount looks healthy, serves
	// traffic, and forgets every ban on every restart.
	FailOpen bool `json:"failOpen,omitempty"`
	// MaxEntries hard-caps the tracked-source table. Entries are LRU-evicted past
	// this point: an unbounded per-IP map is a memory-exhaustion vector under a
	// distributed scan, and it is the known bug in the comparable plugins.
	MaxEntries int         `json:"maxEntries,omitempty"`
	Redis      RedisConfig `json:"redis,omitempty"`
}

// RedisConfig configures the shared-state backend used for multi-replica setups.
type RedisConfig struct {
	Address string `json:"address,omitempty"`
	// Username is the ACL user (Redis 6+); empty authenticates with the
	// password alone, as the "default" user.
	Username  string `json:"username,omitempty"`
	Password  string `json:"password,omitempty"`
	DB        int    `json:"db,omitempty"`
	KeyPrefix string `json:"keyPrefix,omitempty"`
	Timeout   string `json:"timeout,omitempty"`
	// TLS connects with TLS (managed Redis services require it). The server
	// certificate is verified against TLSCAFile, a PEM bundle, or the system
	// roots when that is empty; TLSServerName overrides the name checked,
	// which otherwise is the host part of Address.
	TLS           bool   `json:"tls,omitempty"`
	TLSServerName string `json:"tlsServerName,omitempty"`
	TLSCAFile     string `json:"tlsCAFile,omitempty"`
}

// ClientIPConfig controls how the true client address is resolved and how wide a
// net a ban casts.
type ClientIPConfig struct {
	// TrustedProxies lists CIDRs whose forwarded headers may be believed. It has
	// NO default on purpose: trusting the wrong peer lets an attacker get third
	// parties banned, and banning a CDN edge takes the site down for everyone.
	TrustedProxies []string `json:"trustedProxies,omitempty"`
	// Header names a single-value client-IP header (e.g. Cf-Connecting-Ip). It is
	// only consulted when the TCP peer is itself in TrustedProxies.
	Header string `json:"header,omitempty"`
	// IPv4Prefix and IPv6Prefix set the ban-key width. A /128 IPv6 ban is close to
	// useless because one host normally owns a whole /64 and rotates freely.
	IPv4Prefix int `json:"ipv4Prefix,omitempty"`
	IPv6Prefix int `json:"ipv6Prefix,omitempty"`
}

// AllowlistConfig names traffic that must never be banned.
type AllowlistConfig struct {
	CIDRs      []string `json:"cidrs,omitempty"`
	UserAgents []string `json:"userAgents,omitempty"`
	Paths      []string `json:"paths,omitempty"`
}

// DetectorsConfig switches individual detection signals on and off.
type DetectorsConfig struct {
	Signatures SignatureConfig  `json:"signatures,omitempty"`
	Honeypots  HoneypotConfig   `json:"honeypots,omitempty"`
	UserAgent  UserAgentConfig  `json:"userAgent,omitempty"`
	BadPaths   BadPathsConfig   `json:"badPaths,omitempty"`
	BruteForce BruteForceConfig `json:"bruteForce,omitempty"`
	RateAbuse  RateAbuseConfig  `json:"rateAbuse,omitempty"`
	Payload    PayloadConfig    `json:"payload,omitempty"`
	UARotation UARotationConfig `json:"uaRotation,omitempty"`
}

// SignatureConfig matches known-bad request paths before the backend is touched.
type SignatureConfig struct {
	Enabled     bool     `json:"enabled,omitempty"`
	UseDefaults bool     `json:"useDefaults,omitempty"`
	Patterns    []string `json:"patterns,omitempty"`
	Exclude     []string `json:"exclude,omitempty"`
}

// HoneypotConfig lists paths no legitimate client would ever request.
type HoneypotConfig struct {
	Enabled bool     `json:"enabled,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

// UserAgentConfig matches scanner tooling by its User-Agent.
type UserAgentConfig struct {
	Enabled     bool     `json:"enabled,omitempty"`
	UseDefaults bool     `json:"useDefaults,omitempty"`
	Patterns    []string `json:"patterns,omitempty"`
	BanEmptyUA  bool     `json:"banEmptyUA,omitempty"`
	// StaleBrowsers adds defaultStaleBrowsers to the patterns: browsers that
	// predate TLS 1.2 and so cannot be what an HTTPS request claims to come
	// from. Off by default, and independent of UseDefaults. See the list for
	// what it catches and for the two kinds of real client that send one.
	StaleBrowsers bool `json:"staleBrowsers,omitempty"`
	// CrawlerPatterns extends defaultCrawlers with your own (regular
	// expressions, case-insensitive) — GPTBot, ClaudeBot, whatever you want the
	// crawler policy below to cover. They behave exactly like the built-ins under
	// every policy.
	CrawlerPatterns []string `json:"crawlerPatterns,omitempty"`
	// Crawlers decides what happens to the commercial SEO and backlink crawlers in
	// defaultCrawlers — MJ12bot, AhrefsBot, SemrushBot and friends. They are not
	// scanners, so the default is to have no opinion about them at all.
	//
	//	"ignore" (default) — the list is unused; crawlers are treated like any
	//	                     other client and can still trip other detectors.
	//	"ban"              — a matching crawler is banned like any other detection:
	//	                     a ban record is written, so it is then refused on EVERY
	//	                     router this instance protects, and it escalates.
	//	"block"            — a matching crawler is refused on THIS router only, with
	//	                     rejectStatus. No ban record, no offence, no escalation.
	//	"exempt"           — a matching crawler is exempt from every detector and
	//	                     from the ban list, checked per request and reported
	//	                     as "crawler-exempt" (see exemptFor).
	//
	// THIS SETTING IS PER ROUTER. Unlike every other detector option it is read
	// from the middleware definition that handled the request, falling back to the
	// instance-wide value when a definition does not state one. That is what lets a
	// single instance refuse crawlers on placeholder hosts while serving them on a
	// content site, without splitting the ban list across two instances.
	//
	// Prefer "block" to "ban" when the instance also protects a site you want
	// crawled. The ban list is keyed by source and shared by the whole instance, so
	// one "ban" on a placeholder host refuses that crawler everywhere — and setting
	// "ignore" on the content site does NOT undo it, because the ban is consulted
	// before any crawler policy is. "block" writes nothing shared, so each router
	// genuinely decides for itself.
	//
	// "exempt" also forgives an existing ban, because the allowlist is checked
	// before the ban list — but be clear about what it costs: a User-Agent is
	// trivially forged, so it hands anyone who copies the string a free pass past
	// every detector. "ban" and "block" carry no such risk; the worst a forged UA
	// achieves is getting its own author refused.
	Crawlers string `json:"crawlers,omitempty"`
}

// Crawler policy values for UserAgentConfig.Crawlers.
const (
	crawlersIgnore = "ignore"
	crawlersBan    = "ban"
	crawlersBlock  = "block"
	crawlersExempt = "exempt"
)

// crawlerPolicy normalises UserAgentConfig.Crawlers. An unrecognised value is
// returned as-is so the caller that validates can name it in the error.
//
// declared reports whether THIS middleware definition stated a policy at all,
// which is what makes the setting per-router: a definition that said nothing
// inherits the instance-wide value rather than overriding it with the default.
func (c *Config) crawlerPolicy() (policy string, declared bool) {
	p := strings.ToLower(strings.TrimSpace(c.Detectors.UserAgent.Crawlers))
	if p == "" {
		return crawlersIgnore, false
	}
	return p, true
}

// BadPathsConfig is a leaky bucket over DISTINCT paths that produced an error
// status. Counting distinct paths rather than raw 404 volume is what stops one
// broken link, hammered by a legitimate client, from banning that client.
//
// Capacity defaults to 20. It was 10, and on a host that answers 404 to
// everything — a placeholder domain, or any catch-all — "capacity 10" means
// nothing more than "asked for 11 URLs", which several well-behaved agents do as
// a matter of course. Every false positive observed on a live deployment came
// from this detector at 10, and all of them were discovery rather than scanning:
// an MCP client walking its 11 well-known paths, and a legal-notice compliance
// crawler trying 13 spellings of /impressum. Real scanning does not sit near the
// line — the wordlists seen alongside them ran 200 to 600 distinct paths a
// minute — so the gap between 13 and 20 costs nothing and buys the benefit of
// the doubt.
//
// Lower it if the routes behind you serve real 404s to real users, where a
// scanner has to work harder to be distinguishable.
//
// Leak is a drain rate, not a window, and it is the setting that decides how
// slow a scanner may be: one remembered path drains per interval, so a source
// probing slower than that never accumulates. Capacity 20 at 10s sees nothing
// slower than six paths a minute; at 10m it sees one every ten minutes, and
// also bans a client that fails twenty different paths over an afternoon. The
// bucket is kept until it has drained, however long the source stays away.
type BadPathsConfig struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Capacity int    `json:"capacity,omitempty"`
	Leak     string `json:"leak,omitempty"`
	Statuses []int  `json:"statuses,omitempty"`
	// PerHost counts the same failing path on a different Host as a different
	// path. Off by default.
	//
	// A scanner in front of several sites does not need a long wordlist: three
	// webshell names tried on nineteen hosts are fifty-seven probes and three
	// distinct paths, and at one deployment the source that sent exactly that
	// was never banned. With PerHost they are fifty-seven distinct items.
	//
	// The cost is a client that fails ONE path on many hosts: a monitor or a
	// crawler asking each of your sites for a /favicon.ico none of them has
	// counts once per host, and reaches Capacity on Capacity hosts. Allowlist
	// your own monitoring before turning this on.
	PerHost bool `json:"perHost,omitempty"`
}

// BruteForceConfig counts auth failures against real endpoints.
type BruteForceConfig struct {
	Enabled  bool     `json:"enabled,omitempty"`
	Statuses []int    `json:"statuses,omitempty"`
	Paths    []string `json:"paths,omitempty"`
	Capacity int      `json:"capacity,omitempty"`
	Window   string   `json:"window,omitempty"`
}

// RateAbuseConfig bans sources exceeding a request rate regardless of status.
type RateAbuseConfig struct {
	Enabled bool `json:"enabled,omitempty"`
	RPS     int  `json:"rps,omitempty"`
	Burst   int  `json:"burst,omitempty"`
}

// PayloadConfig matches injection probes in the query string and, optionally, the body.
type PayloadConfig struct {
	Enabled      bool     `json:"enabled,omitempty"`
	UseDefaults  bool     `json:"useDefaults,omitempty"`
	Patterns     []string `json:"patterns,omitempty"`
	ScanQuery    bool     `json:"scanQuery,omitempty"`
	ScanBody     bool     `json:"scanBody,omitempty"`
	MaxBodyBytes int      `json:"maxBodyBytes,omitempty"`
}

// UARotationConfig is a leaky bucket over DISTINCT user-agents per source, the
// badPaths bucket applied to the User-Agent header. Off by default.
//
// A browser sends one user-agent; a scanner that rotates them to look like many
// clients sends a different one per request. Over 15 days at one deployment, 133
// banned scanners used 6 or more distinct user-agents within 60s, while among
// sources with real traffic only 6 did, all cloud-hosted bots; real Googlebot
// peaked at 5. One source sent ClaudeBot, CCBot, cohere-ai, Meta-WebIndexer,
// Qwenbot, KimiBot and Bytespider within one second while probing for secrets,
// and a campaign of 30 addresses that no other detector caught rotated 9-10
// user-agents over 10 requests each.
//
// The false-positive risk is many real clients behind one key: CGNAT, a
// corporate NAT, or a shared IPv6 /64. Leak is a drain rate, not a window: one
// remembered user-agent drains per interval, so capacity 8 at 60s trips on 8
// distinct user-agents arriving faster than one a minute.
type UARotationConfig struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Capacity int    `json:"capacity,omitempty"`
	Leak     string `json:"leak,omitempty"`
}

// EnforcementConfig decides what happens to a source once it is flagged.
type EnforcementConfig struct {
	// RejectStatus is returned to banned sources. 404 hides the middleware's
	// existence from the scanner; 403 is honest.
	RejectStatus int    `json:"rejectStatus,omitempty"`
	RejectBody   string `json:"rejectBody,omitempty"`
	// RejectContentType is the Content-Type of the rejection, for a rejectBody
	// that is HTML or JSON rather than text.
	RejectContentType string `json:"rejectContentType,omitempty"`
	// Escalation is the ban-duration ladder, applied by offence count.
	// A "0" entry means permanent.
	Escalation []string `json:"escalation,omitempty"`
	// Decay is how long a source must behave before its offence count drops.
	Decay  string       `json:"decay,omitempty"`
	Tarpit TarpitConfig `json:"tarpit,omitempty"`
	Subnet SubnetConfig `json:"subnet,omitempty"`
}

// SubnetConfig escalates from banning sources to banning the range they share,
// once Threshold distinct sources in one range have been banned within Window.
// Off by default.
//
// Research scanners walk whole ranges, so every ban is a fresh first offence and
// the escalation ladder never engages. Over 15 days at one deployment 205 banned
// addresses sat in a single /24 and 176 in another (Palo Alto Cortex Xpanse),
// 184 in two Censys-style /24s, and about 50 in each of three IPv6 /48s.
// Simulating 5 bans per /24 within 24h: 28 ranges banned, 316 backend probes
// stopped, 1146 per-address ban entries saved. The would-be collateral was 21
// never-banned addresses, almost all other scanners plus Tor exits.
//
// That collateral is the cost: a range ban also refuses innocent neighbours —
// Tor exits, shared hosting, CGNAT. It never covers the allowlist or
// trustedProxies (see refuseDangerousBan), it climbs one escalation ladder per
// range, and only automatic bans count towards it. IPv4Prefix and IPv6Prefix
// must be wider than clientIP's ban-key widths.
type SubnetConfig struct {
	Enabled    bool   `json:"enabled,omitempty"`
	IPv4Prefix int    `json:"ipv4Prefix,omitempty"`
	IPv6Prefix int    `json:"ipv6Prefix,omitempty"`
	Threshold  int    `json:"threshold,omitempty"`
	Window     string `json:"window,omitempty"`
}

// TarpitConfig slows banned clients down instead of rejecting them outright.
// Off by default: every tarpitted request holds a Traefik goroutine and a client
// connection for the whole delay, so an attacker with many connections turns it
// into a self-inflicted denial of service. MaxConcurrent is the safety valve.
type TarpitConfig struct {
	Enabled       bool   `json:"enabled,omitempty"`
	Delay         string `json:"delay,omitempty"`
	MaxConcurrent int    `json:"maxConcurrent,omitempty"`
}

// NotifyConfig pushes ban and unban events outside the plugin.
type NotifyConfig struct {
	Webhooks  []WebhookConfig `json:"webhooks,omitempty"`
	Chat      ChatConfig      `json:"chat,omitempty"`
	AbuseIPDB AbuseIPDBConfig `json:"abuseipdb,omitempty"`
	Timeout   string          `json:"timeout,omitempty"`
}

// WebhookConfig is the generic escape hatch. It is also how OS-firewall
// enforcement works: a privileged helper container consumes these events and
// applies nftables rules, because os/exec does not exist under Yaegi.
type WebhookConfig struct {
	URL     string            `json:"url,omitempty"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Events  []string          `json:"events,omitempty"`
}

// ChatConfig posts human-readable notifications.
type ChatConfig struct {
	// Kind is one of "discord", "slack", "ntfy" or "gotify".
	Kind   string   `json:"kind,omitempty"`
	URL    string   `json:"url,omitempty"`
	Events []string `json:"events,omitempty"`
}

// AbuseIPDBConfig reports offenders to and optionally checks them against AbuseIPDB.
type AbuseIPDBConfig struct {
	Enabled       bool   `json:"enabled,omitempty"`
	APIKey        string `json:"apiKey,omitempty"`
	Report        bool   `json:"report,omitempty"`
	Check         bool   `json:"check,omitempty"`
	MinConfidence int    `json:"minConfidence,omitempty"`
	CacheTTL      string `json:"cacheTTL,omitempty"`
	// Endpoint is the API root, https://api.abuseipdb.com unless you run a
	// compatible proxy or stand-in. The interpreter smoke test points it at a
	// fake, which is how the decoding of a live answer gets exercised under
	// Yaegi at all.
	Endpoint string `json:"endpoint,omitempty"`
}

// GeoConfig enriches the admin UI with country information. Display only: a
// lookup failure must never influence a ban decision.
type GeoConfig struct {
	Enabled  bool   `json:"enabled,omitempty"`
	Provider string `json:"provider,omitempty"`
	CacheTTL string `json:"cacheTTL,omitempty"`
	// Timeout bounds one lookup.
	Timeout string `json:"timeout,omitempty"`
	// Endpoint is the lookup root: http://ip-api.com by default, the pro
	// endpoint or a self-hosted compatible service if you have one.
	Endpoint string `json:"endpoint,omitempty"`
}

// AdminConfig exposes the web GUI. Disabled by default and shipped with no
// default token: this surface can unban IPs and edit rules from inside the
// reverse proxy, and Traefik gives a plugin-served page no authentication at all.
type AdminConfig struct {
	Enabled bool `json:"enabled,omitempty"`
	// PathPrefix is intercepted on whatever router this middleware is attached to.
	PathPrefix string `json:"pathPrefix,omitempty"`
	// Token is compared in constant time against the X-Scanguard-Token header or
	// a Bearer credential. Required whenever Enabled is true.
	Token string `json:"token,omitempty"`
	// TrustForwardedUser honours X-Forwarded-User from an upstream SSO proxy
	// (Authelia, Authentik, oauth2-proxy) as an alternative to the token.
	TrustForwardedUser bool `json:"trustForwardedUser,omitempty"`
	// ReadOnly serves the dashboard but refuses every mutation.
	ReadOnly bool `json:"readOnly,omitempty"`
	// EventLogSize bounds the in-memory ring buffer backing the live event view.
	// The instance has one: consoles sharing it must agree (see claimConsole).
	EventLogSize int `json:"eventLogSize,omitempty"`
	// ServeOnDetectionRoutes re-enables a behaviour that used to be implicit: every
	// DETECTION middleware sharing this runtime answering the admin surface at
	// PathPrefix on every router it protects, using an admin block it never
	// declared itself. Declare it on the block you actually wrote — normally the
	// uiMode console's.
	//
	// This does not affect prefix mode. A detection middleware that declares its
	// own admin.enabled has asked to serve the console on its router, and still
	// does, whatever this is set to.
	//
	// That is almost never what an operator wants. The console and the detector
	// are two middleware definitions sharing one runtime, so a console configured
	// once — on its own router, behind its own IP allowlist — silently turned every
	// protected route into a second, unguarded entrance to it. The admin API stays
	// token-gated either way, but the static console is served unauthenticated by
	// design, and the whole point of putting the console on a private router is
	// that it is not reachable anywhere else.
	//
	// Leave this false. Set it only if you deliberately want the console answering
	// on the same routers the detector protects, and understand that whatever
	// guards the console's own router does not apply there. Like EventLogSize, it
	// is one value per instance.
	ServeOnDetectionRoutes bool `json:"serveOnDetectionRoutes,omitempty"`
}

// CreateConfig returns the default plugin configuration. Traefik calls this
// before decoding the user's dynamic configuration over the top, so any field the
// user omits keeps the value set here.
func CreateConfig() *Config {
	return &Config{
		Enabled:         true,
		InstanceName:    "default",
		RetireAfter:     "10m",
		DryRun:          false,
		ObserveResponse: true,
		Store: StoreConfig{
			Backend:          "memory",
			Path:             "/var/lib/scanguard/state.json",
			SnapshotInterval: "30s",
			FlushDebounce:    "1s",
			FailOpen:         true,
			MaxEntries:       50000,
			Redis: RedisConfig{
				Address:   "",
				KeyPrefix: "scanguard:",
				Timeout:   "2s",
			},
		},
		ClientIP: ClientIPConfig{
			TrustedProxies: []string{},
			Header:         "",
			IPv4Prefix:     32,
			IPv6Prefix:     64,
		},
		Allowlist: AllowlistConfig{
			CIDRs:      []string{},
			UserAgents: []string{},
			Paths:      []string{},
		},
		Detectors: DetectorsConfig{
			Signatures: SignatureConfig{Enabled: true, UseDefaults: true},
			Honeypots:  HoneypotConfig{Enabled: true},
			UserAgent:  UserAgentConfig{Enabled: true, UseDefaults: true, BanEmptyUA: false},
			// Statuses and Escalation are intentionally left empty here: see the
			// note on defaultBadPathStatuses. mapstructure merges into a
			// pre-populated slice rather than replacing it, so a default set at
			// this point would leak into whatever the operator configures.
			BadPaths: BadPathsConfig{
				Enabled:  true,
				Capacity: 20,
				Leak:     "10s",
			},
			BruteForce: BruteForceConfig{
				Enabled:  false,
				Capacity: 5,
				Window:   "60s",
			},
			RateAbuse: RateAbuseConfig{Enabled: false, RPS: 50, Burst: 100},
			Payload: PayloadConfig{
				Enabled:      false,
				UseDefaults:  true,
				ScanQuery:    true,
				ScanBody:     false,
				MaxBodyBytes: 8192,
			},
			UARotation: UARotationConfig{Enabled: false, Capacity: 8, Leak: "60s"},
		},
		Enforcement: EnforcementConfig{
			RejectStatus:      403,
			RejectContentType: defaultRejectContentType,
			Decay:             "24h",
			Tarpit: TarpitConfig{
				Enabled:       false,
				Delay:         "3s",
				MaxConcurrent: 50,
			},
			Subnet: SubnetConfig{IPv4Prefix: 24, IPv6Prefix: 48, Threshold: 5, Window: "24h"},
		},
		Notify: NotifyConfig{
			Timeout: "5s",
			AbuseIPDB: AbuseIPDBConfig{
				Report:        true,
				Check:         false,
				MinConfidence: 75,
				CacheTTL:      "24h",
				Endpoint:      abuseIPDBBase,
			},
		},
		Geo: GeoConfig{
			Enabled:  false,
			Provider: "ip-api",
			Timeout:  "3s",
			CacheTTL: "168h",
			Endpoint: ipAPIBase,
		},
		Admin: AdminConfig{
			Enabled:      false,
			PathPrefix:   "/__scanguard",
			EventLogSize: 500,
		},
	}
}

// List defaults live here rather than in CreateConfig, and that is a correctness
// requirement rather than a preference.
//
// Traefik decodes plugin configuration with mapstructure, which merges into a
// slice that already has elements instead of replacing it. Pre-populating
// Enforcement.Escalation with four rungs and then configuring one rung yields the
// operator's value at index 0 followed by three defaults they never asked for —
// silently. So CreateConfig leaves these empty and they are applied afterwards,
// when the decoder can no longer confuse them.
var (
	defaultBadPathStatuses = []int{400, 401, 403, 404, 405, 501}
	defaultBruteStatuses   = []int{401, 403}
	defaultEscalation      = []string{"1h", "24h", "168h", "0"}
)

// normalizeDefaults fills in the list defaults CreateConfig has to leave empty,
// so the console shows what is actually in force rather than a blank field.
func (c *Config) normalizeDefaults() {
	if len(c.Detectors.BadPaths.Statuses) == 0 {
		c.Detectors.BadPaths.Statuses = append([]int{}, defaultBadPathStatuses...)
	}
	if len(c.Detectors.BruteForce.Statuses) == 0 {
		c.Detectors.BruteForce.Statuses = append([]int{}, defaultBruteStatuses...)
	}
	if len(c.Enforcement.Escalation) == 0 {
		c.Enforcement.Escalation = append([]string{}, defaultEscalation...)
	}
}

// permanent is the ban duration meaning "never expires".
const permanent time.Duration = 0

// maxTarpitConcurrent caps enforcement.tarpit.maxConcurrent, which sizes the
// tarpit semaphore and can be set from the console. Every slot is a request
// held open for the whole delay; tens of thousands of them is the self-inflicted
// denial of service the cap exists to prevent, not a setting anyone needs.
const maxTarpitConcurrent = 10000

// defaultRejectContentType is what a rejection is served as unless
// enforcement.rejectContentType says otherwise.
const defaultRejectContentType = "text/plain; charset=utf-8"

// maxPayloadBodyBytes caps detectors.payload.maxBodyBytes. peekBody buffers up
// to this much of every request body with a declared length inside the proxy,
// and the field is console-editable.
const maxPayloadBodyBytes = 1 << 20

// maxEventLogSize caps admin.eventLogSize. Each ring entry can hold about a
// kilobyte of attacker-controlled text, and there are two rings.
const maxEventLogSize = 50000

// parseDuration accepts Go duration syntax plus "0", "never" and "permanent",
// all of which mean "does not expire".
func parseDuration(field, raw string, def time.Duration) (time.Duration, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return def, nil
	}
	switch strings.ToLower(raw) {
	case "0", "never", "permanent", "forever":
		return permanent, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %q is not a valid duration (want e.g. \"30s\", \"1h\", or \"0\" for permanent)", field, raw)
	}
	if d < 0 {
		return 0, fmt.Errorf("%s: duration must not be negative, got %q", field, raw)
	}
	return d, nil
}

// parsePrefixes turns a CIDR list into netip prefixes. A bare address is accepted
// and treated as a host route, because writing "10.1.2.3" instead of "10.1.2.3/32"
// is the single most common configuration slip here.
func parsePrefixes(field string, raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, fmt.Errorf("%s: %q is not a valid CIDR: %w", field, entry, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(entry)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is neither a CIDR nor an IP address", field, entry)
		}
		out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
	}
	return out, nil
}

// statusSet is a tiny set of HTTP status codes. A map lookup beats a linear scan
// on the request path, and the path is interpreted, so the constant matters.
type statusSet map[int]struct{}

func newStatusSet(codes []int) statusSet {
	s := make(statusSet, len(codes))
	for _, c := range codes {
		s[c] = struct{}{}
	}
	return s
}

func (s statusSet) has(code int) bool {
	_, ok := s[code]
	return ok
}

// settings is the validated, parsed, ready-to-use form of Config. Everything
// expensive — duration parsing, CIDR parsing, regex compilation — happens once
// here in New() so the request path stays cheap.
type settings struct {
	enabled         bool
	instanceName    string
	retireAfter     time.Duration
	dryRun          bool
	observeResponse bool
	uiMode          bool

	storeBackend     string
	storePath        string
	snapshotInterval time.Duration
	flushDebounce    time.Duration
	failOpen         bool
	maxEntries       int
	redis            RedisConfig
	redisTimeout     time.Duration
	// redisTLS is the client configuration when store.redis.tls is on.
	redisTLS *tls.Config

	trustedProxies []netip.Prefix
	clientIPHeader string
	ipv4Prefix     int
	ipv6Prefix     int

	allowCIDRs []netip.Prefix
	allowUA    *matcher
	allowPaths *matcher

	sigEnabled    bool
	sigMatcher    *matcher
	sigExclude    *matcher
	honeyEnabled  bool
	honeyPaths    map[string]struct{}
	uaEnabled     bool
	uaMatcher     *matcher
	uaBanEmpty    bool
	badPaths      BadPathsConfig
	badPathsLeak  time.Duration
	badPathsCodes statusSet
	brute         BruteForceConfig
	bruteWindow   time.Duration
	bruteCodes    statusSet
	brutePaths    *matcher
	rate          RateAbuseConfig
	payload       PayloadConfig
	payloadMatch  *matcher
	uaRot         UARotationConfig
	uaRotLeak     time.Duration

	rejectStatus  int
	rejectBody    string
	rejectType    string
	escalation    []time.Duration
	decay         time.Duration
	tarpitEnabled bool
	tarpitDelay   time.Duration
	tarpitMax     int
	subnet        SubnetConfig
	subnetWindow  time.Duration

	notify        NotifyConfig
	notifyTimeout time.Duration
	abuseCacheTTL time.Duration
	abuseEndpoint string

	geoEnabled  bool
	geoProvider string
	geoCacheTTL time.Duration
	geoEndpoint string
	geoTimeout  time.Duration

	// uaCrawlers is the instance-wide detectors.userAgent.crawlers policy: the
	// fallback for a middleware definition that does not state one of its own.
	uaCrawlers string
	// uaCrawlersDeclared is THIS definition's own value, or "" if it stated none.
	// handler.crawlers is captured from it in New(), before a sibling definition
	// can publish different settings over the top. See handler.effectiveCrawlers.
	uaCrawlersDeclared string
	// crawlerMatcher is compiled unconditionally, whatever the policy, because the
	// policy is now a per-request decision and any router may need it.
	crawlerMatcher *matcher

	adminEnabled bool
	// adminServeHere is THIS middleware definition's own answer to "do I serve the
	// admin surface", derived only from the config handed to this New() call. It is
	// copied onto the handler at construction time, for the same reason uiMode is:
	// the shared settings object cannot express a per-middleware decision.
	adminServeHere bool
	// skipCounting is THIS definition's own SkipCounting, copied onto the handler
	// in New for the same reason: it is a per-router decision.
	skipCounting bool
	// adminServeShared is the runtime-wide opt-in that restores the old implicit
	// behaviour: every detection middleware sharing this runtime also answers the
	// admin prefix, using an admin block it never declared itself. Off by default.
	adminServeShared bool
	adminPrefix      string
	adminToken       string
	adminSSO         bool
	adminReadOnly    bool
	eventLogSize     int

	// needsResponse records whether any enabled detector actually requires the
	// response status. If none does, the ResponseWriter is never wrapped and the
	// Flusher/Hijacker passthrough risk disappears entirely for that route.
	needsResponse bool
}

// parse validates the wire configuration and produces the runtime settings.
// Every error here surfaces at Traefik startup, which is the only place a
// configuration mistake is cheap to notice.
func (c *Config) parse() (*settings, error) {
	if c == nil {
		return nil, errors.New("scanguard: nil configuration")
	}
	s := &settings{
		enabled:         c.Enabled,
		instanceName:    strings.TrimSpace(c.InstanceName),
		dryRun:          c.DryRun,
		observeResponse: c.ObserveResponse,
		uiMode:          c.UIMode,
		skipCounting:    c.SkipCounting,
	}
	if s.instanceName == "" {
		s.instanceName = "default"
	}
	var rerr error
	if s.retireAfter, rerr = parseDuration("retireAfter", c.RetireAfter, 10*time.Minute); rerr != nil {
		return nil, rerr
	}

	if err := c.parseStore(s); err != nil {
		return nil, err
	}
	if err := c.parseClientIP(s); err != nil {
		return nil, err
	}
	if err := c.parseAllowlist(s); err != nil {
		return nil, err
	}
	if err := c.parseDetectors(s); err != nil {
		return nil, err
	}
	if err := c.parseEnforcement(s); err != nil {
		return nil, err
	}
	if err := c.parseNotify(s); err != nil {
		return nil, err
	}
	if err := c.parseAdmin(s); err != nil {
		return nil, err
	}

	s.needsResponse = s.badPaths.Enabled || s.brute.Enabled
	return s, nil
}

func (c *Config) parseStore(s *settings) error {
	s.storeBackend = strings.ToLower(strings.TrimSpace(c.Store.Backend))
	if s.storeBackend == "" {
		s.storeBackend = "memory"
	}
	switch s.storeBackend {
	case "memory", "file", "redis":
	default:
		return fmt.Errorf("store.backend: %q is not one of memory, file, redis", c.Store.Backend)
	}
	s.storePath = strings.TrimSpace(c.Store.Path)
	if s.storeBackend == "file" && s.storePath == "" {
		return errors.New("store.path is required when store.backend is \"file\"")
	}
	if s.storeBackend == "redis" && strings.TrimSpace(c.Store.Redis.Address) == "" {
		return errors.New("store.redis.address is required when store.backend is \"redis\"")
	}

	var err error
	if s.snapshotInterval, err = parseDuration("store.snapshotInterval", c.Store.SnapshotInterval, 30*time.Second); err != nil {
		return err
	}
	if s.flushDebounce, err = parseDuration("store.flushDebounce", c.Store.FlushDebounce, time.Second); err != nil {
		return err
	}
	if s.flushDebounce > time.Minute {
		// The janitor writes at least every snapshotInterval anyway; a longer
		// window is a larger loss on a crash for nothing.
		return fmt.Errorf("store.flushDebounce: %s is above the ceiling of 1m", c.Store.FlushDebounce)
	}
	if s.snapshotInterval == permanent {
		s.snapshotInterval = 30 * time.Second
	}
	if s.redisTimeout, err = parseDuration("store.redis.timeout", c.Store.Redis.Timeout, 2*time.Second); err != nil {
		return err
	}
	if s.redisTimeout == permanent {
		// "0" reads as "never" everywhere else, but here it reached
		// SetDeadline(now) and every Redis command timed out before it was sent.
		return errors.New("store.redis.timeout must be a positive duration")
	}
	s.failOpen = c.Store.FailOpen
	s.maxEntries = c.Store.MaxEntries
	if s.maxEntries <= 0 {
		s.maxEntries = 50000
	}
	s.redis = c.Store.Redis
	if strings.TrimSpace(s.redis.KeyPrefix) == "" {
		s.redis.KeyPrefix = "scanguard:"
	}
	// The prefix becomes the SCAN MATCH pattern. Glob characters in it would
	// write keys literally and then match none of them back, so every refresh
	// emptied the local cache and every ban held for one janitor interval.
	if strings.ContainsAny(s.redis.KeyPrefix, `*?[]\`) {
		return fmt.Errorf("store.redis.keyPrefix: %q must not contain the glob characters * ? [ ] or \\", s.redis.KeyPrefix)
	}
	if s.storeBackend == "redis" {
		if s.redis.Username != "" && s.redis.Password == "" {
			return errors.New("store.redis.username is set but store.redis.password is empty")
		}
		if s.redis.TLS {
			tc, err := redisTLSConfig(s.redis)
			if err != nil {
				return err
			}
			s.redisTLS = tc
		}
	}
	return nil
}

// redisTLSConfig builds the client side of store.redis.tls. The CA bundle is
// read here, at parse time, so a missing or unreadable file is a startup
// error rather than a connection that fails on every janitor tick.
func redisTLSConfig(rc RedisConfig) (*tls.Config, error) {
	name := strings.TrimSpace(rc.TLSServerName)
	if name == "" {
		host, _, err := net.SplitHostPort(rc.Address)
		if err != nil {
			host = rc.Address
		}
		name = host
	}
	tc := &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}
	if path := strings.TrimSpace(rc.TLSCAFile); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("store.redis.tlsCAFile: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("store.redis.tlsCAFile: %s holds no PEM certificate", path)
		}
		tc.RootCAs = pool
	}
	return tc, nil
}

func (c *Config) parseClientIP(s *settings) error {
	var err error
	if s.trustedProxies, err = parsePrefixes("clientIP.trustedProxies", c.ClientIP.TrustedProxies); err != nil {
		return err
	}
	s.clientIPHeader = strings.TrimSpace(c.ClientIP.Header)
	if s.clientIPHeader != "" && len(s.trustedProxies) == 0 {
		// Honouring a client-IP header from an untrusted peer is not a hardening
		// gap, it is a remote "ban anyone you like" primitive. Refuse to start.
		return errors.New("clientIP.header is set but clientIP.trustedProxies is empty: " +
			"an attacker could then set that header per request to evade bans and to get " +
			"arbitrary third parties banned. List the CIDRs of your CDN or load balancer.")
	}

	s.ipv4Prefix = c.ClientIP.IPv4Prefix
	if s.ipv4Prefix == 0 {
		s.ipv4Prefix = 32
	}
	if s.ipv4Prefix < 8 || s.ipv4Prefix > 32 {
		return fmt.Errorf("clientIP.ipv4Prefix: %d is outside 8-32", s.ipv4Prefix)
	}
	s.ipv6Prefix = c.ClientIP.IPv6Prefix
	if s.ipv6Prefix == 0 {
		s.ipv6Prefix = 64
	}
	if s.ipv6Prefix < 16 || s.ipv6Prefix > 128 {
		return fmt.Errorf("clientIP.ipv6Prefix: %d is outside 16-128", s.ipv6Prefix)
	}
	return nil
}

func (c *Config) parseAllowlist(s *settings) error {
	var err error
	if s.allowCIDRs, err = parsePrefixes("allowlist.cidrs", c.Allowlist.CIDRs); err != nil {
		return err
	}
	// The crawler list is deliberately NOT folded in here for the "exempt" policy.
	// It used to be, but the policy is per-router now and these settings are shared
	// by every router on the instance, so baking it in would apply one router's
	// answer to all of them. exemptFor consults the policy per request instead.
	if s.allowUA, err = newMatcher("allowlist.userAgents", c.Allowlist.UserAgents); err != nil {
		return err
	}
	if s.allowPaths, err = newMatcher("allowlist.paths", c.Allowlist.Paths); err != nil {
		return err
	}
	return nil
}

func (c *Config) parseDetectors(s *settings) error {
	d := c.Detectors
	var err error

	s.sigEnabled = d.Signatures.Enabled
	sigPatterns := d.Signatures.Patterns
	if d.Signatures.UseDefaults {
		sigPatterns = append(append([]string{}, defaultSignatures...), sigPatterns...)
	}
	if s.sigMatcher, err = newMatcher("detectors.signatures.patterns", sigPatterns); err != nil {
		return err
	}
	if s.sigEnabled && s.sigMatcher == nil {
		return errors.New("detectors.signatures is enabled but no patterns are configured " +
			"(set useDefaults: true or provide patterns)")
	}
	if s.sigExclude, err = newMatcher("detectors.signatures.exclude", d.Signatures.Exclude); err != nil {
		return err
	}

	s.honeyEnabled = d.Honeypots.Enabled
	s.honeyPaths = make(map[string]struct{}, len(d.Honeypots.Paths))
	for _, p := range d.Honeypots.Paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("detectors.honeypots.paths: %q must start with \"/\"", p)
		}
		s.honeyPaths[p] = struct{}{}
	}
	if len(s.honeyPaths) == 0 {
		// Enabled with no trap paths is not an error — an operator may wire the
		// detector up and add paths later from the console — but there is
		// nothing to detect until then.
		s.honeyEnabled = false
	}

	s.uaEnabled = d.UserAgent.Enabled
	policy, declared := c.crawlerPolicy()
	switch policy {
	case crawlersIgnore, crawlersBan, crawlersBlock, crawlersExempt:
	default:
		return fmt.Errorf("detectors.userAgent.crawlers: %q is not one of %q, %q, %q, %q",
			d.UserAgent.Crawlers, crawlersIgnore, crawlersBan, crawlersBlock, crawlersExempt)
	}
	s.uaCrawlers = policy
	if declared {
		s.uaCrawlersDeclared = policy
	}
	uaPatterns := d.UserAgent.Patterns
	if d.UserAgent.UseDefaults {
		uaPatterns = append(append([]string{}, defaultUserAgents...), uaPatterns...)
	}
	if d.UserAgent.StaleBrowsers {
		// After the operator's own patterns, and into a fresh slice: uaPatterns
		// may still be the configuration's own.
		uaPatterns = append(append([]string{}, uaPatterns...), defaultStaleBrowsers...)
	}
	if s.uaMatcher, err = newMatcher("detectors.userAgent.patterns", uaPatterns); err != nil {
		return err
	}
	// Always compiled, never folded into uaMatcher. Kept separate so a crawler hit
	// reports detector "crawler" rather than "user-agent", and so the scanner
	// patterns are still tested first — defaultUserAgents has \bsemrushbot-ba\b,
	// which must keep reporting as a scanner and not as the crawler \bsemrushbot\b.
	crawlerPatterns := append(append([]string{}, defaultCrawlers...), d.UserAgent.CrawlerPatterns...)
	if s.crawlerMatcher, err = newMatcher("detectors.userAgent.crawlerPatterns", crawlerPatterns); err != nil {
		return err
	}
	s.uaBanEmpty = d.UserAgent.BanEmptyUA

	s.badPaths = d.BadPaths
	if s.badPaths.Capacity <= 0 {
		s.badPaths.Capacity = 20
	}
	// Same bucket as uaRotation, same ceiling: the remembered set is capped at
	// maxDistinctPaths and starts over when full, so above it a path seen before
	// counts as new again and the capacity is never reached.
	if s.badPaths.Enabled && s.badPaths.Capacity > maxDistinctPaths {
		return fmt.Errorf("detectors.badPaths.capacity: %d is above %d, the most distinct paths a source is remembered for", s.badPaths.Capacity, maxDistinctPaths)
	}
	if s.badPathsLeak, err = parseDuration("detectors.badPaths.leak", d.BadPaths.Leak, 10*time.Second); err != nil {
		return err
	}
	if s.badPathsLeak == permanent {
		return errors.New("detectors.badPaths.leak must be a positive duration")
	}
	codes := d.BadPaths.Statuses
	if len(codes) == 0 {
		codes = defaultBadPathStatuses
	}
	s.badPathsCodes = newStatusSet(codes)

	s.brute = d.BruteForce
	if s.brute.Capacity <= 0 {
		s.brute.Capacity = 5
	}
	if s.bruteWindow, err = parseDuration("detectors.bruteForce.window", d.BruteForce.Window, time.Minute); err != nil {
		return err
	}
	if s.bruteWindow == permanent {
		return errors.New("detectors.bruteForce.window must be a positive duration")
	}
	bcodes := d.BruteForce.Statuses
	if len(bcodes) == 0 {
		bcodes = defaultBruteStatuses
	}
	s.bruteCodes = newStatusSet(bcodes)
	if s.brutePaths, err = newMatcher("detectors.bruteForce.paths", d.BruteForce.Paths); err != nil {
		return err
	}

	s.rate = d.RateAbuse
	if s.rate.Enabled {
		if s.rate.RPS <= 0 {
			return errors.New("detectors.rateAbuse.rps must be positive when the detector is enabled")
		}
		if s.rate.Burst <= 0 {
			s.rate.Burst = s.rate.RPS * 2
		}
	}

	s.payload = d.Payload
	payloadPatterns := d.Payload.Patterns
	if d.Payload.UseDefaults {
		payloadPatterns = append(append([]string{}, defaultPayloadPatterns...), payloadPatterns...)
	}
	if s.payloadMatch, err = newMatcher("detectors.payload.patterns", payloadPatterns); err != nil {
		return err
	}
	if s.payload.Enabled && s.payloadMatch == nil {
		return errors.New("detectors.payload is enabled but no patterns are configured")
	}
	if s.payload.MaxBodyBytes <= 0 {
		s.payload.MaxBodyBytes = 8192
	}
	if s.payload.MaxBodyBytes > maxPayloadBodyBytes {
		// Console-editable, and buffered per request inside the proxy.
		return fmt.Errorf("detectors.payload.maxBodyBytes: %d is above the ceiling of %d", s.payload.MaxBodyBytes, maxPayloadBodyBytes)
	}

	s.uaRot = d.UARotation
	if s.uaRot.Capacity == 0 {
		s.uaRot.Capacity = 8
	}
	if s.uaRotLeak, err = parseDuration("detectors.uaRotation.leak", d.UARotation.Leak, time.Minute); err != nil {
		return err
	}
	if s.uaRotLeak == permanent {
		return errors.New("detectors.uaRotation.leak must be a positive duration")
	}
	// The remembered set is capped at maxDistinctPaths and starts over when full,
	// so above that a user-agent seen before counts as new again.
	if s.uaRot.Enabled && (s.uaRot.Capacity < 2 || s.uaRot.Capacity > maxDistinctPaths) {
		return fmt.Errorf("detectors.uaRotation.capacity: %d is outside 2-%d", s.uaRot.Capacity, maxDistinctPaths)
	}
	return nil
}

func (c *Config) parseEnforcement(s *settings) error {
	s.rejectStatus = c.Enforcement.RejectStatus
	if s.rejectStatus == 0 {
		s.rejectStatus = 403
	}
	// 200-599: a 1xx WriteHeader is informational, so the body write that
	// follows it sent a 200 OK, and the console offers this field with no hint.
	if s.rejectStatus < 200 || s.rejectStatus > 599 {
		return fmt.Errorf("enforcement.rejectStatus: %d is not a final HTTP status code (200-599)", s.rejectStatus)
	}
	s.rejectBody = c.Enforcement.RejectBody
	s.rejectType = strings.TrimSpace(c.Enforcement.RejectContentType)
	if s.rejectType == "" {
		s.rejectType = defaultRejectContentType
	}
	if strings.ContainsAny(s.rejectType, "\r\n") {
		return errors.New("enforcement.rejectContentType must be a single header value")
	}

	raw := c.Enforcement.Escalation
	if len(raw) == 0 {
		raw = defaultEscalation
	}
	s.escalation = make([]time.Duration, 0, len(raw))
	for i, entry := range raw {
		field := "enforcement.escalation[" + strconv.Itoa(i) + "]"
		if strings.TrimSpace(entry) == "" {
			// parseDuration returns its default for an empty string, and the only
			// sensible default here is "no such rung" — which does not exist as a
			// duration. Passing 0 made an empty entry a PERMANENT ban, and Traefik's
			// comma-split of "1h,,24h" produces exactly that from a typo.
			return fmt.Errorf("%s: empty entry; every rung needs a duration, or \"0\" for permanent", field)
		}
		d, err := parseDuration(field, entry, 0)
		if err != nil {
			return err
		}
		s.escalation = append(s.escalation, d)
	}

	var err error
	if s.decay, err = parseDuration("enforcement.decay", c.Enforcement.Decay, 24*time.Hour); err != nil {
		return err
	}

	s.tarpitEnabled = c.Enforcement.Tarpit.Enabled
	if s.tarpitDelay, err = parseDuration("enforcement.tarpit.delay", c.Enforcement.Tarpit.Delay, 3*time.Second); err != nil {
		return err
	}
	if s.tarpitEnabled && s.tarpitDelay == permanent {
		return errors.New("enforcement.tarpit.delay must be a positive duration when the tarpit is enabled")
	}
	n := c.Enforcement.Tarpit.MaxConcurrent
	if n <= 0 {
		n = 50
	}
	if n > maxTarpitConcurrent {
		return fmt.Errorf("enforcement.tarpit.maxConcurrent: %d is above the ceiling of %d", n, maxTarpitConcurrent)
	}
	s.tarpitMax = n

	s.subnet = c.Enforcement.Subnet
	if s.subnet.IPv4Prefix == 0 {
		s.subnet.IPv4Prefix = 24
	}
	if s.subnet.IPv6Prefix == 0 {
		s.subnet.IPv6Prefix = 48
	}
	if s.subnet.Threshold == 0 {
		s.subnet.Threshold = 5
	}
	if s.subnetWindow, err = parseDuration("enforcement.subnet.window", c.Enforcement.Subnet.Window, 24*time.Hour); err != nil {
		return err
	}
	if s.subnetWindow == permanent {
		return errors.New("enforcement.subnet.window must be a positive duration")
	}
	// Only when enabled: a deployment that already keys bans at /24 would
	// otherwise fail to start over a setting it does not use.
	if s.subnet.Enabled {
		if p := s.subnet.IPv4Prefix; p < 8 || p >= s.ipv4Prefix {
			return fmt.Errorf("enforcement.subnet.ipv4Prefix: %d must be 8 or more and wider than clientIP.ipv4Prefix (%d)", p, s.ipv4Prefix)
		}
		if p := s.subnet.IPv6Prefix; p < 16 || p >= s.ipv6Prefix {
			return fmt.Errorf("enforcement.subnet.ipv6Prefix: %d must be 16 or more and wider than clientIP.ipv6Prefix (%d)", p, s.ipv6Prefix)
		}
		if s.subnet.Threshold < 2 {
			return fmt.Errorf("enforcement.subnet.threshold: %d must be at least 2", s.subnet.Threshold)
		}
	}
	return nil
}

func (c *Config) parseNotify(s *settings) error {
	s.notify = c.Notify
	var err error
	if s.notifyTimeout, err = parseDuration("notify.timeout", c.Notify.Timeout, 5*time.Second); err != nil {
		return err
	}
	if s.notifyTimeout == permanent {
		s.notifyTimeout = 5 * time.Second
	}
	for i, w := range c.Notify.Webhooks {
		if strings.TrimSpace(w.URL) == "" {
			return fmt.Errorf("notify.webhooks[%d].url is required", i)
		}
		if !isHTTPURL(w.URL) {
			return fmt.Errorf("notify.webhooks[%d].url must be an http(s) URL, got %q", i, w.URL)
		}
		// The event is the request body, so only the methods that carry one.
		// Anything else failed per delivery, in the log, after the fact.
		switch strings.ToUpper(strings.TrimSpace(w.Method)) {
		case "", http.MethodPost, http.MethodPut, http.MethodPatch:
		default:
			return fmt.Errorf("notify.webhooks[%d].method: %q is not one of POST, PUT, PATCH", i, w.Method)
		}
		if err := validateEventFilter(fmt.Sprintf("notify.webhooks[%d].events", i), w.Events); err != nil {
			return err
		}
	}
	if c.Notify.Chat.Kind != "" {
		switch strings.ToLower(c.Notify.Chat.Kind) {
		case "discord", "slack", "ntfy", "gotify":
		default:
			return fmt.Errorf("notify.chat.kind: %q is not one of discord, slack, ntfy, gotify", c.Notify.Chat.Kind)
		}
		if strings.TrimSpace(c.Notify.Chat.URL) == "" {
			return errors.New("notify.chat.url is required when notify.chat.kind is set")
		}
		if !isHTTPURL(c.Notify.Chat.URL) {
			return fmt.Errorf("notify.chat.url must be an http(s) URL, got %q", c.Notify.Chat.URL)
		}
		if err := validateEventFilter("notify.chat.events", c.Notify.Chat.Events); err != nil {
			return err
		}
	}
	if c.Notify.AbuseIPDB.Enabled && strings.TrimSpace(c.Notify.AbuseIPDB.APIKey) == "" {
		return errors.New("notify.abuseipdb.apiKey is required when abuseipdb is enabled")
	}
	// 0 means the default (75); AbuseIPDB scores run 0-100.
	if mc := c.Notify.AbuseIPDB.MinConfidence; mc < 0 || mc > 100 {
		return fmt.Errorf("notify.abuseipdb.minConfidence: %d is outside 1-100", mc)
	}
	if s.abuseCacheTTL, err = parseDuration("notify.abuseipdb.cacheTTL", c.Notify.AbuseIPDB.CacheTTL, 24*time.Hour); err != nil {
		return err
	}
	if s.abuseCacheTTL == permanent {
		// A zero TTL made every cached score stale on arrival: the reputation
		// detector, which reads the cache only, could never fire, and every
		// request re-queued a lookup against a thousand-a-day quota.
		return errors.New("notify.abuseipdb.cacheTTL must be a positive duration")
	}
	s.abuseEndpoint = strings.TrimRight(strings.TrimSpace(c.Notify.AbuseIPDB.Endpoint), "/")
	if s.abuseEndpoint == "" {
		s.abuseEndpoint = abuseIPDBBase
	}
	if !isHTTPURL(s.abuseEndpoint) {
		return fmt.Errorf("notify.abuseipdb.endpoint must be an http(s) URL, got %q", c.Notify.AbuseIPDB.Endpoint)
	}

	s.geoEnabled = c.Geo.Enabled
	s.geoProvider = strings.ToLower(strings.TrimSpace(c.Geo.Provider))
	if s.geoProvider == "" {
		s.geoProvider = "ip-api"
	}
	if s.geoEnabled && s.geoProvider != "ip-api" {
		return fmt.Errorf("geo.provider: %q is not supported (only \"ip-api\")", c.Geo.Provider)
	}
	if s.geoCacheTTL, err = parseDuration("geo.cacheTTL", c.Geo.CacheTTL, 168*time.Hour); err != nil {
		return err
	}
	if s.geoCacheTTL == permanent {
		// Same failure as above, against ip-api's 45 lookups a minute.
		return errors.New("geo.cacheTTL must be a positive duration")
	}
	if s.geoTimeout, err = parseDuration("geo.timeout", c.Geo.Timeout, 3*time.Second); err != nil {
		return err
	}
	if s.geoTimeout == permanent {
		return errors.New("geo.timeout must be a positive duration")
	}
	s.geoEndpoint = strings.TrimRight(strings.TrimSpace(c.Geo.Endpoint), "/")
	if s.geoEndpoint == "" {
		s.geoEndpoint = ipAPIBase
	}
	if !isHTTPURL(s.geoEndpoint) {
		return fmt.Errorf("geo.endpoint must be an http(s) URL, got %q", c.Geo.Endpoint)
	}
	return nil
}

// isHTTPURL reports whether raw is an http or https URL, which is all the
// notifier knows how to send to.
func isHTTPURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	return strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
}

// validateEventFilter refuses event kinds a notifier can never receive. Only
// ban and unban are dispatched (see runtime.record); "reject" and anything else
// used to be accepted and then silently never fired, which looked like a broken
// webhook rather than a filter that cannot match.
func validateEventFilter(field string, events []string) error {
	for _, e := range events {
		switch strings.ToLower(strings.TrimSpace(e)) {
		case eventBan, eventUnban:
		case "":
			return fmt.Errorf("%s: empty entry; list %q, %q, or leave the list out for both", field, eventBan, eventUnban)
		default:
			return fmt.Errorf("%s: %q is never delivered to notifiers; only %q and %q are", field, e, eventBan, eventUnban)
		}
	}
	return nil
}

func (c *Config) parseAdmin(s *settings) error {
	s.adminEnabled = c.Admin.Enabled || c.UIMode
	// Whether THIS middleware answers the admin surface is decided by THIS config
	// and nothing else: a uiMode router is the console, and a detection router that
	// declares its own admin block asked for prefix mode explicitly. What is
	// deliberately excluded is the third case — a detection router with no admin
	// block of its own, answering because a sibling console instance had one.
	s.adminServeHere = c.UIMode || c.Admin.Enabled
	s.adminServeShared = c.Admin.ServeOnDetectionRoutes
	s.adminPrefix = strings.TrimRight(strings.TrimSpace(c.Admin.PathPrefix), "/")
	if s.adminPrefix == "" {
		s.adminPrefix = "/__scanguard"
	}
	if !strings.HasPrefix(s.adminPrefix, "/") {
		return fmt.Errorf("admin.pathPrefix: %q must start with \"/\"", c.Admin.PathPrefix)
	}
	s.adminToken = strings.TrimSpace(c.Admin.Token)
	s.adminSSO = c.Admin.TrustForwardedUser
	s.adminReadOnly = c.Admin.ReadOnly
	s.eventLogSize = c.Admin.EventLogSize
	if s.eventLogSize <= 0 {
		s.eventLogSize = 500
	}
	if s.eventLogSize > maxEventLogSize {
		// Two rings of this many events, each entry up to about a kilobyte of
		// attacker-controlled text, held for the life of the process.
		return fmt.Errorf("admin.eventLogSize: %d is above the ceiling of %d", s.eventLogSize, maxEventLogSize)
	}

	if s.adminEnabled && s.adminSSO {
		// The header is believed from whoever sends it: at this point in the chain
		// the peer is the client, not an auth proxy, so there is nothing to check
		// it against. Safe only when the auth middleware in front of this router
		// overwrites the header on every request, and Traefik's forwardAuth does
		// that only for names listed in authResponseHeaders. Said once per
		// process rather than once per request, but said.
		warnOnce(s.instanceName, "admin-trust-forwarded-user",
			"admin.trustForwardedUser is on: any request carrying X-Forwarded-User is treated as "+
				"an authenticated administrator and the token is not checked; make sure the auth "+
				"middleware in front of the console overwrites that header (Traefik forwardAuth: "+
				"list it in authResponseHeaders) and that no other route reaches this instance's console",
			nil)
	}
	if s.adminEnabled && s.adminToken == "" && !s.adminSSO {
		// This page can unban IPs and edit detection rules from inside the reverse
		// proxy, and Traefik contributes no authentication to it whatsoever.
		which := "admin.enabled is true"
		if c.UIMode && !c.Admin.Enabled {
			which = "uiMode is true (which turns the admin surface on)"
		}
		return errors.New(which + " but neither admin.token nor admin.trustForwardedUser is set: " +
			"the admin UI would be reachable, and mutable, by anyone who can reach the router it is attached to")
	}
	if s.adminToken != "" && len(s.adminToken) < 16 {
		return errors.New("admin.token must be at least 16 characters")
	}
	return nil
}

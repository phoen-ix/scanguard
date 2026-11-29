// Package scanguard is a Traefik middleware plugin that detects HTTP
// vulnerability scanning, bans the source, and serves its own web GUI for
// inspecting and managing those bans.
//
// It is built for Traefik v3 and runs under the Yaegi interpreter, which shapes
// several decisions that would look odd in ordinary Go: the admin UI is a string
// constant rather than an embedded asset because //go:embed does not work under
// Yaegi and fails silently; the Redis client is hand-written because mainstream
// ones do not survive interpretation; long-lived state lives in a process-global
// registry because Traefik re-runs New for every router on every configuration
// reload and never calls anything on the way out.
package scanguard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// disableEnv is an out-of-band kill switch, read at construction time. It exists
// for the case where the thing you have locked yourself out of is the admin GUI:
// set it, restart Traefik, and scanguard becomes a pass-through without any
// configuration edit.
const disableEnv = "SCANGUARD_DISABLE"

// New creates a scanguard middleware instance.
//
// Traefik calls this once per router that references the middleware, and again
// for every one of them on each dynamic-configuration reload. It must therefore
// be cheap, idempotent, and must never panic: a panic here takes down the whole
// configuration, not just this route.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	if config == nil {
		return nil, errors.New("scanguard: no configuration supplied")
	}
	if next == nil {
		return nil, errors.New("scanguard: no next handler supplied")
	}

	if v := os.Getenv(disableEnv); v == "1" || strings.EqualFold(v, "true") {
		logWarn(config.InstanceName, "disabled by "+disableEnv+"; requests pass through unchecked", nil)
		return next, nil
	}

	s, err := config.parse()
	if err != nil {
		return nil, fmt.Errorf("scanguard (%s): %w", name, err)
	}
	if !s.enabled {
		return next, nil
	}

	rt, err := acquireRuntime(s, config, newConfigID(config), name)
	if err != nil {
		return nil, fmt.Errorf("scanguard (%s): %w", name, err)
	}

	// s is this middleware's OWN parsed settings: what acquireRuntime published
	// may hold a sibling console's admin block instead.
	h := &handler{
		next:         next,
		rt:           rt,
		uiMode:       s.uiMode,
		crawlers:     s.uaCrawlersDeclared,
		skipCounting: s.skipCounting,
		observe:      s.observeResponse,
	}
	if h.skipCounting && !h.uiMode {
		// Said once per build, because nothing else shows it: the console
		// reports the instance's detectors, and these are off for one router.
		logInfo(s.instanceName, "counting detectors are off for this router", map[string]interface{}{
			"router": name,
			"off":    "badPaths, bruteForce, uaRotation, rateAbuse",
		})
	}
	if s.adminServeHere {
		h.admin = s
	}
	return h, nil
}

// handler is the per-router middleware. It holds no durable state: that lives on
// the shared runtime, because this struct is discarded and rebuilt whenever any
// container on the host starts or stops.
//
// uiMode is the one exception, and it has to be per-handler rather than on the
// shared settings: the console and the detector are two middleware definitions
// sharing one runtime, and a global uiMode flag would put the detector into
// console mode the moment the console was constructed.
//
// crawlers is the third exception. detectors.userAgent.crawlers is per-router by
// design (see UserAgentConfig.Crawlers): one instance may protect placeholder
// hosts that should refuse SEO crawlers and a content site that wants them, and
// splitting instances to express that would split the ban list too. It is read
// from THIS definition's own parsed settings, before a sibling definition can
// publish different shared settings over the top, and it is excluded from
// configFingerprint so two definitions differing only in this value do not fight
// over the shared settings on every reload.
//
// admin is the second exception, for exactly the same reason. It is THIS
// definition's own parsed settings when it was itself configured to answer the
// admin surface (uiMode, or its own admin.enabled), nil otherwise, and its admin
// block (token, trustForwardedUser, readOnly, pathPrefix) is the one this router
// answers with. Read from the shared settings instead, two consoles on one
// instanceName both answered with whichever block Traefik built last: a
// read-only team console made the main console read-only, and an SSO console
// made a token console take any X-Forwarded-User. Nor does a detector that
// declared no admin block answer the surface at all, unless the console opted
// into serveOnDetectionRoutes: configuring the console once, on its own guarded
// router, used to open an unguarded copy of it on every route the detector
// protects.
type handler struct {
	next     http.Handler
	rt       *runtime
	uiMode   bool
	admin    *settings
	crawlers string
	// skipCounting is this definition's Config.SkipCounting: its requests are
	// not fed to the per-source counters.
	skipCounting bool
	// observe is this definition's Config.ObserveResponse. Whether the
	// ResponseWriter is wrapped is a property of the route, streaming or not,
	// and the README has always said to set it "on that route". It used to be
	// read from the settings the instance shares, where the definition Traefik
	// built last decided for every sibling: a streaming route was wrapped
	// because its sibling observed, or a site lost its response detectors
	// because its sibling streamed.
	observe bool
}

// requestFacts is what the detectors, the ban record, the event log and the log
// line need to know about a request, captured once before anything further down
// the chain runs.
//
// Captured rather than read from *http.Request when needed, because Traefik's
// StripPrefix and ReplacePath middlewares rewrite the same request in place and
// the chain `[scanguard, strip-prefix]` is an ordinary one. Read after next had
// returned, req.URL.Path was the stripped path: the brute-force `paths` regex
// never matched the login path the client actually sent, the badPaths bucket
// keyed on paths the client never requested, and LastPath in the ban record
// named one of them.
type requestFacts struct {
	method string
	host   string
	path   string
	ua     string
}

func factsOf(req *http.Request) requestFacts {
	return requestFacts{
		method: req.Method,
		host:   req.Host,
		path:   req.URL.Path,
		ua:     req.UserAgent(),
	}
}

// effectiveCrawlers resolves the crawler policy for this router: its own declared
// value, else the instance-wide one. Resolved per request rather than at New() so
// a console edit of the instance value reaches routers that stated no policy
// immediately, without waiting for a Traefik reload.
func (h *handler) effectiveCrawlers(s *settings) string {
	if h.crawlers != "" {
		return h.crawlers
	}
	return s.uaCrawlers
}

func (h *handler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	s := h.rt.settings()
	if s == nil {
		h.next.ServeHTTP(rw, req)
		return
	}

	// Admin surface. In uiMode this instance serves only the console and never
	// calls next, so it belongs on its own router. It answers with this router's
	// own admin block over the shared settings; a detector that declared none
	// answers only under serveOnDetectionRoutes, with the block the runtime holds.
	own := h.admin
	if own == nil && s.adminEnabled && s.adminServeShared {
		own = s
	}
	if own != nil && (h.uiMode || underPrefix(req.URL.Path, own.adminPrefix)) {
		view := *s
		view.adminPrefix = own.adminPrefix
		view.adminToken = own.adminToken
		view.adminSSO = own.adminSSO
		view.adminReadOnly = own.adminReadOnly
		h.rt.serveAdmin(&view, h.uiMode, rw, req)
		return
	}

	now := time.Now()
	h.rt.stats.Requests.Add(1)
	facts := factsOf(req)
	h.rt.topHosts.add(facts.host)

	res := s.resolve(req)

	// Allowlists and unattributable requests short-circuit before any detector
	// runs, so a bad rule can never lock out an exempt source.
	//
	// A SOURCE-level exemption — unattributable, trusted proxy, allowlisted CIDR
	// or User-Agent — is a statement about who the client is, so it bypasses
	// everything, the ban list included. A PATH exemption is not, and is handled
	// after the ban lookup instead; see below.
	crawlers := h.effectiveCrawlers(s)
	exemptReason, exempted := s.exemptFor(req, res, crawlers)
	if exempted && exemptReason != exemptPath {
		h.rt.stats.Skipped.Add(1)
		h.rt.topExempt.add(exemptReason)
		h.next.ServeHTTP(rw, req)
		return
	}

	// "Most probed paths" and "Top sources" are fed here, from every request that
	// a detector could have acted on — not from applyBan.
	//
	// Fed from applyBan they ranked only the request that happened to trip a ban,
	// which on a live deployment was 1,907 of 294,526 rejected requests: less than
	// one percent of the traffic, ranked under a label promising all of it. The
	// giveaway was /robots.txt topping "most probed paths", which was crawler ban
	// volume rather than probing. Both tallies are capped and pruned, so the
	// attacker-controlled key space stays bounded (see tally).
	if !exempted {
		h.rt.topPaths.add(facts.path)
		h.rt.topSources.add(res.key.String())
	}

	// The hot path proper: one map lookup under a read lock.
	//
	// A dry run consults its shadow list here as well, and a hit ends the request
	// the same way — recorded, counted, then passed to the backend instead of
	// rejected. Skipping the detectors for an already-banned source is the whole
	// point: enforcement only ever detects a source once, so a dry run that kept
	// detecting would report an escalation ladder that enforcement would never
	// have climbed.
	ban, banned := h.rt.store().get(res.key, now)
	if banned {
		h.rt.store().countHit(res.key)
	} else if s.dryRun {
		if ban, banned = h.rt.shadow.get(res.key, now); banned {
			h.rt.shadow.countHit(res.key)
		}
	}
	if banned {
		// Counted only when a request is actually refused. A dry run passes it to
		// the backend, and a "Rejected" tile that counts passes is the same lie
		// the shadow list exists to prevent (see runtime.shadow).
		if !s.dryRun {
			h.rt.stats.Rejected.Add(1)
		}
		h.rt.events.add(Event{
			Kind:     eventReject,
			Key:      ban.Key,
			Client:   res.client.String(),
			Detector: ban.Detector,
			Rule:     ban.Rule,
			Method:   facts.method,
			Host:     facts.host,
			Path:     facts.path,
			UA:       facts.ua,
			Status:   s.rejectStatus,
			DryRun:   s.dryRun,
		})
		if !s.dryRun {
			h.rt.reject(s, rw, req)
			return
		}
		h.next.ServeHTTP(rw, req)
		return
	}

	// The path allowlist means "this path must never CAUSE a ban", not "this path
	// is a way around one". It used to return before the ban lookup above, which
	// made it a rejection bypass: a banned source could reach the backend simply by
	// prefixing its probe with an allowlisted path. Observed in the wild against
	// the usual `^/\.well-known/acme-challenge/` entry — a source banned minutes
	// earlier fetched eight webshell names under it, every one proxied to the
	// backend. Harmless against a static file server, not harmless in front of
	// anything that executes.
	//
	// Detection is still skipped, so the original purpose holds: a probe-shaped
	// ACME path cannot get the ACME client banned.
	if exempted {
		h.rt.stats.Skipped.Add(1)
		h.rt.topExempt.add(exemptReason)
		h.next.ServeHTTP(rw, req)
		return
	}

	if det := h.rt.detectRequest(s, crawlers, !h.skipCounting, req, res, now); det != nil {
		if det.detector == detectorCrawler && crawlers == crawlersBlock {
			// Router-local refusal: no ban record, no offence, no escalation, so
			// nothing about this reaches the other routers on this instance. That
			// is the entire difference from "ban", and the reason "block" exists:
			// the ban list is shared, so a crawler banned on a placeholder host
			// would otherwise be refused on the content site too — and no policy
			// set there could undo it, because the ban list is consulted first.
			if !s.dryRun {
				h.rt.stats.Rejected.Add(1)
			}
			h.rt.events.add(Event{
				Kind:     eventReject,
				Key:      res.key.String(),
				Client:   res.client.String(),
				Detector: det.detector,
				Rule:     det.rule,
				Method:   facts.method,
				Host:     facts.host,
				Path:     facts.path,
				UA:       facts.ua,
				Status:   s.rejectStatus,
				DryRun:   s.dryRun,
			})
			if !s.dryRun {
				h.rt.reject(s, rw, req)
				return
			}
			h.next.ServeHTTP(rw, req)
			return
		}
		h.rt.applyBan(s, res, det, facts, now)
		if !s.dryRun {
			h.rt.stats.Rejected.Add(1)
			h.rt.reject(s, rw, req)
			return
		}
		// A dry run passes the request on, but unobserved: enforcement would
		// have refused it, so the response detectors must not count its answer
		// either, or a dry run reports detections enforcement would never make.
		h.next.ServeHTTP(rw, req)
		return
	}

	// Response observation is opt-in and skipped for protocol upgrades, so a
	// WebSocket handshake reaches the backend holding the original ResponseWriter
	// and can still be hijacked.
	if h.observe && s.needsResponse && !h.skipCounting && !isUpgrade(req) {
		obs := newResponseObserver(rw, s.instanceName)
		h.next.ServeHTTP(obs, req)

		// facts, not req: the chain below may have rewritten the request by now.
		if det := h.rt.detectResponse(s, facts, res, obs.status, time.Now()); det != nil {
			// The response is already on its way to the client, so this ban takes
			// effect from the source's next request. That is inherent to any
			// status-based detector, not something to work around.
			h.rt.applyBan(s, res, det, facts, time.Now())
		}
		return
	}

	h.next.ServeHTTP(rw, req)
}

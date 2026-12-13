package scanguard

// Default rulesets. These are regular expressions in RE2 syntax (Go's regexp
// package): no lookahead, no lookbehind, no backreferences. All matching is
// case-insensitive, so patterns are written in lower case.
//
// Curation principle: a default pattern must be something a legitimate client of
// a site that does not run the software in question would never request. Paths
// that are merely *sensitive* (/admin, /login, /api) are excluded — they are
// where false positives come from. Paths belonging to widely-deployed software
// whose own users would trip over them (Exchange autodiscover, ACME challenges)
// are excluded for the same reason.
//
// If you run WordPress, disable detectors.signatures or add an exclude for the
// wp-* patterns; otherwise your own admin traffic will ban you.

// defaultSignatures matches request paths that only a scanner asks for.
var defaultSignatures = []string{
	// WordPress — the single largest source of background scanning.
	`/wp-login\.php`,
	`/wp-admin(?:/|$)`,
	`/wp-config\.php`,
	`/xmlrpc\.php`,
	`/wp-content/(?:plugins|themes)/[^/]+/.*\.php`,
	// The whole directory, not just PHP inside it: the observed sweeps walk
	// /wp-includes/assets/, /wp-includes/js/jquery/, /wp-includes/l10n/ and friends
	// looking for a directory listing, and never reach a .php at all.
	`/wp-includes/`,

	// Joomla, the counterpart to the WordPress block above. Extension manifests are
	// the version-disclosure step of a Joomla sweep: every extension ships one, they
	// sit at a predictable path, and nothing renders them. A browser on a Joomla site
	// loads an extension's JS and CSS, never its XML.
	`/plugins/(?:editors|system|content|authentication|user)/[^/]+/.*\.xml$`,
	`/(?:components/com_|modules/mod_)[^/]+/.*\.xml$`,

	// Exposed VCS and editor metadata.
	// Past the four files a sweep opens with: the refs, logs and packed-refs are
	// what a dump of the repository is rebuilt from, and the same wordlists walk
	// them all. 230 sources / 11,990 requests in 14 days at one deployment.
	`/\.git/(?:config|head|index|logs/|refs/|info/refs|packed-refs|orig_head|fetch_head|commit_editmsg|description)`,
	`/\.svn/(?:entries|wc\.db)`,
	`/\.hg/(?:requires|hgrc)`,
	`/\.bzr/`,
	`/\.idea/(?:workspace\.xml|modules\.xml|datasources\.xml)`,
	`/\.vscode/sftp\.json`,
	`/\.ds_store$`,

	// FTP/SFTP deployment credentials written by editor and IDE plugins. These are
	// probed as a SET, not individually: the scanner that asked for
	// /.vscode/sftp.json above requested /sftp-config.json in the same second, so
	// covering one file of the pair catches half a sweep and bans nobody. Each of
	// these stores host, username and password in plaintext, and no legitimate
	// client of any site has a reason to fetch one.
	`/sftp-config(?:-alt\d*)?\.json`,
	`/\.ftpconfig`,
	`/\.remote-sync\.json`,
	`/(?:sitemanager|recentservers)\.xml`,
	`/ws_ftp\.ini`,

	// Credentials and secrets left in webroots.
	// The separators after .env are the ones editors and deploy scripts leave
	// behind: .env.local, .env~, .env-sample, .env_backup. 469 sources asked for
	// the last three forms in 14 days, and the bare [./] let every one through.
	`/\.env(?:$|[./~_-])`,
	`/\.aws/credentials`,
	`/\.ssh/(?:id_[a-z0-9_]+|authorized_keys)`,
	`/\.npmrc$`,
	`/\.htpasswd$`,
	// A bare "credentials" or "secrets" is only a probe at the webroot or inside a
	// dot-directory; anywhere else it is an API route — /api/v1/credentials,
	// /vault/secrets — and the unanchored form banned that application's own
	// logged-in users on first visit. With an extension it is a file, and a file
	// by that name is a probe wherever it sits: the next pattern, which the
	// optional extension here used to duplicate (and which() then named this one).
	`(?:^/|/\.[^/]+/)(?:credentials|secrets|id_rsa)$`,
	`/(?:credentials|secrets|id_rsa)\.(?:txt|json|yml|yaml)$`,
	// The singular, at the webroot only. /secret.json and /secret.yaml head the
	// same wordlists (205 sources in 14 days at one deployment), but a repository
	// on a code-hosting site keeps a Kubernetes secret.yaml under its own path,
	// and a reader there must not be banned for opening it.
	`^/secret\.(?:txt|json|ya?ml)$`,
	// Cloud, container and mail credentials, all dotfiles a webroot never serves.
	// Seen probed as one set by the same wordlists that ask for /.env: 1,616
	// requests from 108 addresses in nine days at one small deployment.
	`/\.(?:s3cfg|boto|netrc|msmtprc|esmtprc|gitconfig|amplifyrc|terraform\.tfstate)(?:$|[?/%])`,
	`/\.(?:docker/(?:config|secrets)\.json|terraform/credentials\.tfrc\.json)$`,
	// Framework configuration files that carry database and API credentials. None
	// is ever served by a correctly deployed application: Spring reads
	// application.properties off the classpath, ASP.NET reads appsettings.json off
	// disk, and neither maps into the webroot.
	`^/(?:config/)?(?:application|bootstrap)\.(?:properties|ya?ml)$`,
	`^/appsettings(?:\.[a-z]+)?\.json$`,
	// A backup of a WordPress config, which is the live credentials with an
	// extension that stops PHP executing it and starts the web server serving it.
	// Distinct from /wp-config.php itself, which a running site does have.
	`/\.?wp-config\.(?:php\.(?:bak|old|save|swp|orig|txt)|old|bak|save|orig|txt|dist|sample)$`,
	// rclone stores cloud-storage credentials here in plaintext.
	`/rclone\.conf$`,
	// Laravel's log, which routinely contains stack traces with connection strings.
	`/storage/logs/laravel\.log$`,

	// Database and admin panels.
	`/(?:phpmyadmin|phpmyadm1n|pma|myadmin|mysqladmin)(?:/|$)`,
	`/adminer(?:\.php|/|$)`,
	// CouchDB's list of databases, the opening request of a sweep for an open
	// CouchDB. 66 sources in 14 days at one deployment.
	`^/_all_dbs$`,
	// Webroot only. Every one of the 19 hits this produced on a live deployment
	// was at the top level; unanchored it also matched /downloads/site.zip and
	// /releases/web.zip, which are ordinary assets.
	`^/(?:db|database|backup|dump|www|site|web)\.(?:sql|zip|tar\.gz|tgz|rar|7z)$`,

	// PHP webshells and known RCE entrypoints.
	`/(?:shell|c99|r57|wso|alfa|b374k|indoxploit|mini)\.php`,
	`/vendor/phpunit/phpunit/src/util/php/eval-stdin\.php`,
	`/_ignition/(?:execute-solution|health-check)`,
	// Go's pprof handlers. net/http/pprof registers on DefaultServeMux, so this is
	// exposed by accident rather than on purpose, and it hands out heap dumps and
	// full goroutine stacks. 1,021 requests from 252 addresses in nine days.
	`^/debug/pprof(?:/|$)`,
	// A POST to an interpreter path is a command-execution attempt against an
	// appliance or a misconfigured CGI handler. No HTTP application routes these.
	`^/bin/(?:sh|bash|busybox)$`,
	`/(?:cgi-bin|scripts)/.*\.(?:sh|pl|cgi)$`,

	// Local-file-read targets and traversal, matched in the PATH.
	//
	// These same three patterns exist in defaultPayloadPatterns, and that is not a
	// duplication: the payload detector only ever inspects RawQuery, and the
	// signature detector only ever inspects req.URL.Path. Nothing inspects the full
	// URI, so a probe for /etc/passwd sent as a path -- which is how
	// /@fs/etc/passwd, /static../etc/passwd and /../../../../etc/passwd arrive --
	// is invisible to the query-side copy.
	//
	// Behind Traefik's default sanitizePath, forward-slash dot segments are
	// resolved before the plugin sees the path (/static/../../../../etc/passwd
	// arrives as /etc/passwd); the backslash, %5C and %2F forms are not, and those
	// are what the traversal pattern sees. With sanitizePath off, nothing resolves
	// them and it sees every form as sent.
	//
	// Both separators, in both encodings. The plain `(?:\.\./){2,}` form missed
	// `..\..\..\var/log/apache2/access.log`, which is how the same wordlists send
	// it at a target they think is Windows. Go decodes %5C into a backslash in
	// URL.Path, so the decoded form is what a detector normally sees — but Traefik
	// can be configured to preserve encoded separators, and the payload copy of
	// this pattern reads RawQuery, which is never decoded. Hence all four.
	`/etc/(?:passwd|shadow)\b`,
	`/proc/self/(?:environ|cmdline)`,
	`(?:(?:\.\.|%2e%2e)(?:[\\/]|%2f|%5c)){2,}`,
	// Vite's dev server exposes arbitrary file reads under /@fs/ (CVE-2025-30208
	// and CVE-2025-30209). /@fs/ is an internal dev-server route: it has no meaning
	// in a production build, so nothing legitimate requests it.
	`/@fs/`,
	// The rest of the Vite dev-server namespace, same reasoning as /@fs/: a
	// production build never serves it, so a request is either a probe or a
	// deployment that shipped its dev server.
	`^/@vite/`,

	// A PHP file inside an upload or image directory. This is where a webshell lands
	// after an upload bypass, and it is the one place a correctly configured site
	// never executes PHP from — which is what keeps this off legitimate traffic.
	`/(?:uploads?|images?|img)/.*\.php$`,
	// blueimp jQuery-File-Upload. Only the handler class, never the upload endpoint
	// itself: a site using the library POSTs to /server/php/index.php as designed,
	// but UploadHandler.php is an include and is only ever fetched by a probe.
	`/server/php/uploadhandler\.php$`,

	// Appliance and framework CVE probes seen constantly in the wild.
	`/boaform/(?:admin|formlogin)`,
	`/hnap1`,
	`/gponform/`,
	`/goform/`,
	`/setup\.cgi`,
	`/remote/fgt_lang`,
	// FortiGate's SSL-VPN again: its login check, sent without the language probe
	// above. 24 sources in 14 days at one deployment.
	`/remote/logincheck$`,
	`/dana-na/`,
	`/\+cscoe\+/`,
	// MobileIron CVE-2020-15505 is sent as /mifs/.;/services/LogService. Traefik's
	// default sanitizePath drops the `.;` segment, so behind it the plugin sees
	// /mifs/services/LogService; with sanitizePath off, the raw form arrives.
	`/mifs/(?:\.;/|services/logservice)`,
	// Its `..;` form, /mifs/..;/services/LogService, arrives as /services/LogService
	// after sanitizePath resolves `..;` as a parent segment. Anchored to the whole
	// path on purpose, to keep false positives down; the owner accepted the
	// remaining risk (2026-11-28).
	`^/services/logservice$`,
	`/solr/[^/]+/(?:admin|config|dataimport)`,
	`/struts/[^/]*\.action`,
	`/manager/(?:html|text)/`,
	`/jenkins/script`,
	`/api/jsonws/invoke`,
	`/nacos/v1/(?:auth/users|cs/configs)`,
	`/druid/(?:index\.html|websession\.html)`,
	`/geoserver/web`,
	`/actuator/(?:env|heapdump|jolokia|threaddump|configprops|beans|mappings)`,
	`/console/login/loginform\.jsp`,
	`/telescope/requests`,
	// ConnectWise ScreenConnect's client installer, which is how a sweep finds a
	// ScreenConnect server and which nothing else serves. 18 sources, 125
	// requests in 14 days at one deployment.
	`/bin/screenconnect\.clientsetup\.`,
	`/server-status$`,
	// NOT /.well-known/traffic-advice: Chrome's Private Prefetch Proxy fetches it
	// from ordinary sites, and on a live deployment it matched six of Google's
	// proxy addresses in two weeks and nothing else. .well-known paths are
	// excluded on principle for exactly this reason.

	// Configuration and credential files aimed at developer machines and AI
	// tooling, measured over 14 days of live traffic: each was requested by
	// sources that were caught later on a different path, so matching them cuts
	// the time to ban, and none matched a real endpoint on any of nine real
	// services in the same window. All are dotfiles or configuration files that
	// no webroot serves.
	`/\.aws/config$`,
	`/\.(?:anthropic|claude)/`,
	`/\.config/(?:gcloud|anthropic|gh|llm)/`,
	`/(?:litellm(?:_config|/config)?|openai-proxy(?:/config)?|bedrock/config)\.(?:ya?ml|json|toml)$`,
	`/\.git-credentials$`,
	`/\.(?:bashrc|zshrc|bash_profile|bash_history|profile)$`,
	`/\.(?:travis|gitlab-ci)\.ya?ml$`,
	`/\.circleci/config\.ya?ml$`,
	`/\.github/workflows/`,
	`/secrets\.env$`,
	`/serverless\.ya?ml$`,
	// elFinder's PHP connector (CVE-2019-9194, CVE-2021-32682) and the Hikvision
	// command-injection endpoint (CVE-2021-36260), both probed as single requests.
	`/filemanager/php/connector(?:\.minimal)?\.php`,
	`/sdk/weblanguage`,

	// Measured over 15 days of live traffic at one deployment (946k requests).
	// Each was requested only by sources that also probed for something else, and
	// none matched any 2xx answer of the real services behind it.
	//
	// phpinfo() output: paths, modules, environment and often credentials in one
	// page. 391 sources / 8,478 requests.
	`/php[_-]?info\.php$`,
	// A PHP file directly under /wp-content/. What WordPress keeps at that level
	// (index.php, drop-ins such as object-cache.php) is included by PHP, never
	// requested over HTTP, so a request is a probe for a dropped webshell.
	// 56 sources / 454 requests.
	`/wp-content/[^/]+\.php$`,
	// Plugin and theme readme/changelog: the version-disclosure step of a
	// WordPress sweep, which then looks the version up in a CVE list. A browser
	// never loads them. 18 sources / 334 requests.
	`/wp-content/(?:plugins|themes)/[^/]+/(?:readme|changelog)\.txt$`,

	// Development surfaces that a production deployment never serves, measured
	// over eight days of live traffic at one deployment (478k requests). Each was
	// requested only by sources that probed for other things too, and the only
	// 2xx answers came from single-page applications that answer 200 to any path.
	//
	// Symfony's dev front controller and web profiler. The profiler hands out the
	// container's parameters, including database credentials, which is what
	// /app_dev.php/_profiler/open?file=app/config/parameters.yml asks for.
	// 214 sources / 543 requests.
	`/app_dev\.php(?:/|$)`,
	`/_profiler(?:/|$)`,
	// ownCloud graphapi (CVE-2023-49103): a phpinfo() page inside a vendored test
	// directory, reached with a static-file suffix so the server executes it.
	// 6 sources / 9 requests, but a single request is a full environment dump.
	`/graphapi/vendor/microsoft/microsoft-graph/tests/getphpinfo\.php`,

	// Measured over 14 days of live traffic at one deployment (897k requests).
	// These are the rest of the wordlists whose first entries the patterns above
	// already match: on a protected router the source is banned before it gets
	// this far, so they only showed in full on four routers that had no
	// protection, at 100 to 470 sources each. None was answered 2xx by a real
	// service; the only 2xx came from two single-page applications that answer
	// 200 to any path.
	//
	// Most are anchored to the webroot on purpose. A code-hosting site serves a
	// repository's own compose file, CI configuration or .vscode/settings.json
	// from a path under the repository, and a browser there must not be banned
	// for reading one.
	//
	// Credential stores and configuration of developer and AI tooling, all of
	// them dot-directories of a home directory, not of a webroot.
	`^/\.(?:kube|cursor|continue|codex|gemini|codeium|streamlit|dbeaver|azure|cargo)/`,
	`^/\.vscode/settings\.json$`,
	`^/\.(?:pypirc|pgpass|my\.cnf|dockercfg|htaccess|gitmodules)$`,
	// Deployment and pipeline definitions left in the webroot.
	`^/(?:docker-compose(?:\.override)?|compose)\.ya?ml$`,
	`^/(?:(?:bitbucket|azure)-pipelines\.ya?ml|jenkinsfile|\.drone\.ya?ml|\.appveyor\.ya?ml|ansible\.cfg)$`,
	`^/(?:\.terraform/)?terraform\.tf(?:state(?:\.backup)?|vars)$`,
	// Any file named for its environment at the webroot: /config.env,
	// /production.env, /sendgrid.env.
	`^/[a-z0-9_.-]+\.env$`,
	// Framework secrets and configuration that the framework reads off disk and
	// never serves: the Rails master key, Symfony's parameters, Django's
	// settings, Magento's and Drupal's database credentials, IIS's web.config,
	// a Google OAuth client secret.
	`/config/master\.key$`,
	`/parameters\.ya?ml$`,
	`^/(?:app/)?settings\.py$`,
	`/app/etc/(?:env\.php|local\.xml(?:\.additional)?)$`,
	`/sites/default/settings\.php$`,
	`^/web\.config$`,
	`/client_secrets?\.json$`,
	// An editor's or an administrator's copy of a PHP configuration file: the
	// extension stops PHP executing it and starts the web server serving it.
	`/(?:config|configuration|settings)\.php\.(?:bak|old|save|swp|orig)$`,
	// Logs and diagnostics pages: WordPress's debug log, ASP.NET's error log and
	// trace viewer, Apache's mod_info and Yii's debug module.
	`/wp-content/debug\.log$`,
	`/(?:elmah|trace)\.axd$`,
	`^/server-info$`,
	`/debug/default/(?:view|index|toolbar)$`,
}

// defaultUserAgents matches security tooling that identifies itself.
//
// Generic HTTP client strings (curl, python-requests, Go-http-client, wget) are
// deliberately absent: they are overwhelmingly used by legitimate automation,
// monitoring and API clients, and banning them is how you take down your own
// uptime checks. Add them yourself if your site genuinely has no API consumers.
var defaultUserAgents = []string{
	`\bnikto\b`,
	`\bsqlmap\b`,
	`\bnmap\s+scripting\s+engine\b`,
	`\bmasscan\b`,
	`\bzgrab\b`,
	`\bnuclei\b`,
	`\bacunetix\b`,
	`\bnetsparker\b`,
	`\bwpscan\b`,
	`\b(?:dirbuster|dirsearch|gobuster|feroxbuster|ffuf)\b`,
	`\bwhatweb\b`,
	`\bjoomscan\b`,
	`\b(?:arachni|w3af|skipfish)\b`,
	`\b(?:openvas|nessus)\b`,
	`\bmetasploit\b`,
	`\bhydra\b`,
	`\b(?:zmeu|morfeus)\b`,
	`\bxrumer\b`,
	`\bsemrushbot-ba\b`,
	`\bl9(?:explore|tcpid|scan)\b`,
	`\bcensysinspect\b`,
	`\binternet-measurement\.com\b`,

	// Internet-wide survey scanners that name themselves in the user-agent and
	// nowhere else. They are here rather than among the signatures because they
	// only ever request "/" — there is no path for a signature to match, so a
	// user-agent pattern is the only thing that can see them at all. Measured as
	// the single largest miss on a live deployment.
	//
	// Same category as censysinspect and internet-measurement.com above: honest,
	// non-destructive, and still a port scan of your estate. Remove them if you
	// would rather be surveyed.
	// Both halves of the observed string, so a change to either the greeting or
	// the documentation URL still matches.
	`hello from palo alto networks|\bcortex-xpanse\b`,
	// Single-CVE detection sweeps. The CVE and the tool name change every month,
	// so these match the shape rather than any one campaign: a user-agent that
	// names a CVE is announcing a vulnerability scan.
	`\bcve-\d{4}-\d{4,7}-(?:detect|scan|check|poc|exploit|validator)\b`,
	`^cve-\d{4}-\d{4,7}(?:[/\s]|$)`,

	// A Chrome user-agent with no AppleWebKit and no Safari token. Real Chrome has
	// emitted both for its entire existence, so this string cannot come from the
	// browser it claims to be — it is forged, and badly. Worth its own entry
	// because the traffic behind it is invisible to every other detector: it
	// requests "/", "/login", "/signin" and "/api/auth/signin", which are real
	// endpoints, at roughly one attempt an hour per address. 4,277 requests from
	// 21 addresses in nine days at one deployment, every one a credential probe.
	`^mozilla/5\.0 \([^)]*\) chrome/[\d.]+$`,
	// The same forgery cut short at the other end: a browser string that stops
	// after the WebKit token, where every WebKit browser goes on with "(KHTML,
	// like Gecko)". One such string sent 288,789 requests from 266 addresses in
	// 14 days at one deployment, a third of all its traffic, and each address
	// was caught only once it asked for a signature path. The platform is part
	// of the pattern on purpose: Bytespider's string, "Mozilla/5.0 (compatible;
	// Bytespider; ...) AppleWebKit/537.36", ends the same way, and what happens
	// to a crawler is for the crawler policy to say.
	`^mozilla/5\.0 \((?:windows nt|macintosh|x11)[^)]*\) applewebkit/[\d.]+$`,

	// Self-identifying scanners with no signature-visible path: like the survey
	// scanners above they mostly request "/", so the user-agent is the only thing
	// that can see them.
	`\blibredtail-http\b`,
	`\binfrawatch\b`,
	`\bmcpharvest\b`,
	`visionheight\.com/scan`,

	// Self-naming scanners from 15 days of live traffic at one deployment, each
	// with sources / requests. Every one probed for something; none ever received
	// a 2xx from a real service.
	//
	// There is no pattern for the bare word "scanner", on purpose: mail
	// link-safety scanners (Microsoft SafeLinks, Barracuda) fetch the links in
	// ticket and notification emails, and banning them breaks those links for the
	// person the email was sent to.
	`\bwp-safe-scanner\b`,                // 10 / 507
	`\bauthorized-exposure-audit\b`,      // 24 / 32
	`\bheader-probe\b`,                   // 14 / 19
	`\bosint-scanner\b`,                  // 3 / 814
	`\bgo web pentest tool\b`,            // 3 / 384
	`\bvuln_scanner\b`,                   // 3 / 13
	`\bzmap-proxy-probe\b`,               // 2 / 6
	`\bkeydrop\.io\b|\bonlyscans\.com\b`, // 4 / 16
	`\bodin-scanner\b`,                   // single hit
	`\bgitlab-regex-rce-scanner\b`,       // single hit
	`\bresearch-scan\b`,                  // single hit
}

// defaultStaleBrowsers matches browsers that predate TLS 1.2. It is used only
// when detectors.userAgent.staleBrowsers is on.
//
// None of these could complete the handshake of an HTTPS site today, so over
// HTTPS the header is forged: it comes from a tool that picks a string from an
// old list. At one deployment 229 addresses in 26 /24s visited a login page
// 1.4 times a day each for two weeks, a different one of these strings per
// visit, and posted credentials on some of them. That was 21,500 requests,
// half the site's traffic, and no detector fired: one visit is four requests
// that all succeed, and no address came back often enough to fill a counter.
// These patterns matched 95% of the campaign's requests and every one of its
// addresses, and three other requests on nine real services in the same 14 days.
//
// Opt-in, because two kinds of legitimate client do send them: a retro browser
// on a plain-HTTP site, and a script or integration with a user-agent somebody
// hard-coded in 2008.
var defaultStaleBrowsers = []string{
	// Internet Explorer up to 8 on Windows up to Vista, whose TLS stack ends at
	// 1.0. The operating system is part of the pattern on purpose: IE 11 in
	// compatibility view, and the Windows components built on it, send "MSIE 7.0"
	// from Windows NT 6.1 and later, and those are real.
	`\bmsie [1-8]\.\d+[a-z]?;[^)]*\bwindows (?:nt (?:5\.|6\.0)|9[58])`,
	// The AOL client, discontinued, in both spellings of its token.
	`\b(?:aol|america online browser) \d`,
	// The "U" encryption-strength token on a desktop platform. Firefox dropped it
	// in version 4, Chrome in 11 and Safari in 5.1, all in 2011. Android is
	// absent on purpose: its WebView and the applications built on it still send
	// "Linux; U; Android". So is ARM Linux, which is the Kindle's browser.
	`\((?:windows|macintosh|beos); u;`,
	`\(x11; u; linux(?:;| i\d86| x86_64)`,
}

// defaultCrawlers matches commercial SEO and backlink crawlers: bots that obey
// robots.txt and identify themselves honestly, but that many operators still do
// not want walking their site. They are NOT scanners, and detectors.userAgent
// therefore ignores them unless you opt in with detectors.userAgent.crawlers.
//
// SEARCH ENGINES ARE DELIBERATELY ABSENT. Googlebot, Bingbot, DuckDuckBot,
// Applebot, YandexBot and Baiduspider are how people find a site; banning one is
// a self-inflicted outage that takes weeks to notice and months to undo. If you
// genuinely want to block a search engine, do it in robots.txt, where it is
// visible and reversible — not from a middleware that answers 403.
//
// This list exists because of a real misdiagnosis worth recording: a query-string
// rule written for what looked like a CMS exploitation campaign turned out to be
// catching only MJ12bot, Barkrowler and DotBot re-crawling the URLs of a wiki
// that had been decommissioned days earlier. Crawler policy belongs in a setting
// that says "crawler", not in an injection rule.
var defaultCrawlers = []string{
	`\bmj12bot\b`,
	`\bbarkrowler\b`,
	`\bdotbot\b`,
	`\bahrefsbot\b`,
	`\bsemrushbot\b`,
	`\bblexbot\b`,
	`\bmegaindex\b`,
	`\bdataforseobot\b`,
	`\bserpstatbot\b`,
	`\bpetalbot\b`,
	`\bseekportbot\b`,
	`\bbytespider\b`,
}

// defaultPayloadPatterns matches injection probes in query strings and bodies.
// The payload detector is off by default: it is the highest-false-positive and
// highest-CPU signal here, and it inspects attacker-controlled text on the
// request path.
var defaultPayloadPatterns = []string{
	// ThinkPHP RCE. This lives here rather than in defaultSignatures because the
	// exploit is entirely in the query string, and req.URL.Path is split at the
	// first '?' -- a signature for it could never match.
	`s=/index/\\think`,
	// SQL injection.
	`union[\s/*]+select`,
	`select.{1,80}from\s+information_schema`,
	`\bor\b\s+1\s*=\s*1\b`,
	`'\s*or\s*'1'\s*=\s*'1`,
	`\bsleep\s*\(\s*\d+\s*\)`,
	`\bbenchmark\s*\(\s*\d+`,
	`\bwaitfor\s+delay\b`,

	// Path traversal and local file inclusion.
	`(?:(?:\.\.|%2e%2e)(?:[\\/]|%2f|%5c)){2,}`,
	`/etc/(?:passwd|shadow)\b`,
	`/proc/self/environ`,
	`\bphp://(?:input|filter)`,
	`\bdata://text/plain`,

	// Template and expression injection.
	`\$\{jndi:(?:ldap|rmi|dns)`,
	`\$\{\s*[\w.]+\s*\}\s*$`,
	`\{\{\s*\d+\s*\*\s*\d+\s*\}\}`,

	// Command injection.
	`[;|&]\s*(?:cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\s`,
	`\$\(\s*(?:id|whoami|uname)\s*\)`,
	`\bcmd\.exe\b`,
	`\bpowershell(?:\.exe)?\s+-`,

	// Cross-site scripting.
	`<script[\s>]`,
	`\bon(?:error|load|mouseover)\s*=`,
	`javascript:\s*(?:alert|eval|fetch)`,
	`\bdocument\.cookie\b`,

	// PHP object injection / code execution.
	`\bbase64_decode\s*\(`,
	`\b(?:eval|assert|system|passthru|shell_exec)\s*\(`,
	`\bo:\d+:"[a-z_]`,

	// WordPress REST batch endpoint. Packing many sub-requests into one HTTP request
	// turns a per-request rate limit into a per-hundred one, which is what makes it
	// the current vehicle for WordPress credential stuffing.
	`\brest_route=/+batch/v\d`,
}

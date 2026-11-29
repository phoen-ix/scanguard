package scanguard

import (
	"net/netip"
	"sort"
	"sync"
	"time"
)

// maxDistinctPaths bounds the per-source set of remembered error paths. Without
// it, one source walking a large wordlist would grow this map without limit.
const maxDistinctPaths = 128

// permanentBanHorizon stands in for "never" in banUntil. A permanent ban has no
// expiry to record, but both the burst guard in recordOffence and the retention
// rule in sweep key off banUntil, so a permanent rung records a horizon no request
// will outlive. Leaving the field alone kept the PREVIOUS rung's expiry there,
// which by definition had already passed — the source had to serve that ban out
// to reach this rung — so every request in the burst that earned the permanent
// ban counted as a fresh offence: duplicate ban records, events and webhooks, and
// an offence count that climbed once per concurrent connection.
const permanentBanHorizon = 100 * 365 * 24 * time.Hour

// sourceState is the per-source counter record. It is always process-local, even
// when the ban list is shared through Redis: counters are high-frequency and
// disposable, bans are low-frequency and worth agreeing about.
type sourceState struct {
	lastSeen time.Time

	// Leaky buckets over DISTINCT error paths and DISTINCT user-agents.
	bad, ua distinctBucket

	// Sliding window of authentication failures.
	bruteHits []time.Time

	// Token bucket for request-rate abuse.
	tokens   float64
	tokensAt time.Time

	// Escalation ladder position.
	offences    int
	lastOffence time.Time
	// banUntil is when the ban issued for the last offence ran out. Decay is
	// measured from it rather than from lastOffence; see recordOffence.
	banUntil time.Time
	// banRecorded reports that the ban for the current rung reached the ban list.
	// recordOffence refuses to advance the ladder while banUntil is in the future,
	// and applyBan needs to tell two cases of that apart: a sibling request from
	// the same burst that is writing the ban right now (not recorded yet), and a
	// ban that was written and has since gone missing from the list (recorded).
	banRecorded bool
	// dry reports that the last offence was recorded in a dry run. Such a rung
	// is a hypothetical one, and it is never written to the snapshot: a restart
	// with enforcement on must not find it there as a real one.
	dry bool

	// On a RANGE key's record only: the sources inside it banned within
	// enforcement.subnet.window, and the dry-run mode they were counted in.
	subnetHits map[netip.Prefix]time.Time
	subnetDry  bool
}

// counters is the local per-source counter table, hard-capped and LRU-evicted.
//
// The cap is not an optimisation. An unbounded per-IP map inside a reverse proxy
// is a memory-exhaustion vector that any distributed scan will find, and it is
// the known unfixed bug in the most popular comparable plugin. Keys are already
// aggregated to a prefix before they get here, so the table is bounded by prefix
// count rather than by address count.
type counters struct {
	mu  sync.Mutex
	tbl map[netip.Prefix]*sourceState
	max int
	// evictions counts how many records the cap has discarded, so an operator can
	// see when the table is too small for their traffic.
	evictions int64
}

func newCounters(max int) *counters {
	if max <= 0 {
		max = 50000
	}
	return &counters{tbl: make(map[netip.Prefix]*sourceState), max: max}
}

// getLocked returns the record for key, creating it if needed. The caller holds mu.
func (c *counters) getLocked(key netip.Prefix, now time.Time) *sourceState {
	st, ok := c.tbl[key]
	if !ok {
		// lastSeen is set BEFORE the record joins the table. evictLocked sorts
		// by it, oldest first, and a record inserted with the zero time was the
		// oldest thing in the table: at the cap, every new source's first
		// observation evicted the record that had just been created for it and
		// was then written to an orphan nothing could find again.
		st = &sourceState{lastSeen: now}
		c.tbl[key] = st
		if len(c.tbl) > c.max {
			c.evictLocked()
		}
		return st
	}
	st.lastSeen = now
	return st
}

// evictLocked drops the least-recently-seen tenth of the table. Batching keeps
// the amortised cost of the cap near zero: a full scan happens once per
// max/10 insertions rather than on every insertion.
//
// Records that hold a ladder position go last. A banned source never reaches
// the counters, so its record is the least recently seen thing in the table for
// the whole of its ban: evicting on age alone threw away exactly the rungs the
// ladder exists to remember, and kept the bucket state of sources that had done
// nothing yet.
func (c *counters) evictLocked() {
	type entry struct {
		key    netip.Prefix
		seen   time.Time
		ladder bool
	}
	all := make([]entry, 0, len(c.tbl))
	for k, st := range c.tbl {
		all = append(all, entry{key: k, seen: st.lastSeen, ladder: st.offences > 0})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].ladder != all[j].ladder {
			return !all[i].ladder
		}
		return all[i].seen.Before(all[j].seen)
	})

	drop := len(c.tbl) - c.max + c.max/10
	for i := 0; i < drop && i < len(all); i++ {
		delete(c.tbl, all[i].key)
		c.evictions++
	}
}

// noteBadPath feeds the distinct-bad-path leaky bucket and reports whether it
// overflowed.
//
// Counting DISTINCT paths rather than raw error volume is the single most
// important detail in this file. A legitimate client hammering one broken link
// produces hundreds of 404s and must never be banned; a scanner produces one 404
// each across hundreds of different paths and must be. Only the distinct count
// separates them.
func (c *counters) noteBadPath(key netip.Prefix, path string, now time.Time, capacity int, leak time.Duration) bool {
	if capacity <= 0 || leak <= 0 {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(key, now).bad.note(path, now, capacity, leak)
}

// noteUserAgent feeds the distinct-user-agent leaky bucket and reports whether it
// overflowed. ua is a digest of the header rather than the header itself, so the
// remembered set costs the same whatever length a scanner sends.
func (c *counters) noteUserAgent(key netip.Prefix, ua string, now time.Time, capacity int, leak time.Duration) bool {
	if capacity <= 0 || leak <= 0 {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	return c.getLocked(key, now).ua.note(ua, now, capacity, leak)
}

// distinctBucket is a leaky bucket over DISTINCT items: a repeat of an item
// already remembered adds nothing, each new one adds one, and one drains per
// leak interval. The caller holds counters.mu.
type distinctBucket struct {
	seen  map[string]struct{}
	level float64
	at    time.Time
}

func (b *distinctBucket) note(item string, now time.Time, capacity int, leak time.Duration) bool {
	if !b.at.IsZero() {
		b.level -= float64(now.Sub(b.at)) / float64(leak)
		if b.level <= 0 {
			// The bucket drained: forget the history too, so a source that returns
			// much later starts from a clean slate rather than being unable to ever
			// trip the detector again.
			b.level = 0
			b.seen = nil
		}
	}
	b.at = now

	if b.seen == nil {
		b.seen = make(map[string]struct{}, 8)
	}
	if _, seen := b.seen[item]; seen {
		return false
	}
	if len(b.seen) >= maxDistinctPaths {
		b.seen = make(map[string]struct{}, 8)
	}
	b.seen[item] = struct{}{}

	b.level++
	if b.level >= float64(capacity)-halfEvent {
		b.level = 0
		b.seen = nil
		return true
	}
	return false
}

// holds reports whether the bucket would still have level left at now, without
// draining it. The janitor asks before it drops an idle record: under a leak of
// hours a bucket outlives the idle period, and a record swept in the meantime
// took the source's whole history with it.
func (b *distinctBucket) holds(now time.Time, leak time.Duration) bool {
	if leak <= 0 || b.at.IsZero() {
		return false
	}
	return b.level-float64(now.Sub(b.at))/float64(leak) > 0
}

// halfEvent rounds the continuous bucket level to the nearest whole event when
// deciding whether the bucket has overflowed.
//
// Without it the detector is off by one in a way that depends on timing. The
// level after N distinct paths is N minus the leak accrued between them, so it
// approaches N from below and never reaches it: a capacity of 10 would quietly
// require an 11th path, and exactly when it fired would depend on floating-point
// drift. Comparing at half-event resolution makes "capacity N trips on the Nth
// distinct failing path" true whenever those paths arrive faster than the leak,
// and still lets a genuinely slow source drain the bucket as intended.
const halfEvent = 0.5

// noteAuthFailure feeds the brute-force sliding window and reports whether it filled.
func (c *counters) noteAuthFailure(key netip.Prefix, now time.Time, capacity int, window time.Duration) bool {
	if capacity <= 0 || window <= 0 {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getLocked(key, now)
	cutoff := now.Add(-window)
	kept := st.bruteHits[:0]
	for _, t := range st.bruteHits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	st.bruteHits = append(kept, now)

	// The slice is bounded by this trip: it never holds more than capacity
	// entries, because reaching capacity empties it.
	if len(st.bruteHits) >= capacity {
		st.bruteHits = nil
		return true
	}
	return false
}

// noteRequest feeds the request-rate token bucket and reports whether it was exhausted.
func (c *counters) noteRequest(key netip.Prefix, now time.Time, rps, burst int) bool {
	if rps <= 0 || burst <= 0 {
		return false
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getLocked(key, now)
	if st.tokensAt.IsZero() {
		st.tokens = float64(burst)
	} else {
		st.tokens += now.Sub(st.tokensAt).Seconds() * float64(rps)
		if st.tokens > float64(burst) {
			st.tokens = float64(burst)
		}
	}
	st.tokensAt = now

	st.tokens--
	if st.tokens < 0 {
		st.tokens = 0
		return true
	}
	return false
}

// noteSubnetBan records that member, a source inside rangeKey, was just banned,
// and reports how many distinct members were banned within window and whether
// that reached threshold. A trip starts the count over.
//
// Members counted in a dry run are dropped when enforcement starts, and the
// other way round: hypothetical bans must not add up to a real range ban.
func (c *counters) noteSubnetBan(rangeKey, member netip.Prefix, now time.Time, threshold int, window time.Duration, dry bool) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getLocked(rangeKey, now)
	if st.subnetDry != dry {
		st.subnetHits = nil
		st.subnetDry = dry
	}
	if st.subnetHits == nil {
		st.subnetHits = make(map[netip.Prefix]time.Time)
	}
	cutoff := now.Add(-window)
	for m, at := range st.subnetHits {
		if !at.After(cutoff) {
			delete(st.subnetHits, m)
		}
	}
	st.subnetHits[member] = now

	n := len(st.subnetHits)
	if n >= threshold {
		st.subnetHits = nil
		return n, true
	}
	return n, false
}

// recordOffence advances the escalation ladder for a source and returns its new
// offence count, one-based.
//
// Decay is applied first: a source that has behaved for a full decay period drops
// one rung, so a single bad day does not permanently poison an address that later
// gets reassigned to somebody else by their ISP.
//
// "Behaved" is measured from the moment the previous ban RAN OUT, not from the
// offence that caused it, and the difference is not academic. A banned source
// cannot re-offend while it is banned, so measuring from the offence charges the
// ban's own duration against the decay period. With the shipped ladder that is
// self-defeating: rung 2 is 24h and the default decay is 24h, so every source
// released from a 24h ban has by definition been "quiet" for 24h and drops
// straight back to rung 1. Rungs 3 and 4 are then unreachable no matter how
// persistent the offender is — observed on a real source that oscillated 1h,
// 24h, 1h, 24h for nine days across fourteen bans without ever reaching 7d.
//
// Measuring from expiry makes the ladder behave the way its own configuration
// reads, at any combination of rungs and decay, instead of silently requiring
// decay to exceed the longest rung.
// durationFor maps the new offence number to a ban length so the ban window can
// be recorded in the SAME critical section as the increment; recording it in a
// separate call afterwards reopened the race described below.
// fresh reports whether this call actually advanced the ladder. False means the
// source is still inside the ban window of its last offence: either a second
// request from a burst that has already been dealt with, or a source whose ban
// has gone missing from the list — banRecorded tells the two apart.
func (c *counters) recordOffence(key netip.Prefix, now time.Time, decay time.Duration, durationFor func(int) time.Duration) (offence int, fresh bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getLocked(key, now)

	// Already inside a ban this source has not served out, so this is another
	// request from the same burst rather than a new offence.
	//
	// Without this the counter climbed once per concurrent in-flight request. A
	// scanner opening four connections at once landed on rung 4 in a millisecond:
	// on a live deployment every source that ever reached offence >= 4 got there
	// inside its first burst, in 1-6 ms, and 10 of 98 live bans were 30-day bans
	// handed to a first-time offender. Escalation is supposed to measure "came
	// back", not "was parallel".
	if st.banUntil.After(now) {
		return st.offences, false
	}

	if decay > 0 {
		if since := st.quietSince(); !since.IsZero() {
			if steps := int(now.Sub(since) / decay); steps > 0 {
				st.offences -= steps
				if st.offences < 0 {
					st.offences = 0
				}
			}
		}
	}
	st.offences++
	st.lastOffence = now

	// Recorded here, not after the ban is built. That used to happen about twenty
	// lines later in applyBan, behind a geo lookup, and the gap was wide enough for
	// a concurrent request to record its own offence before the first one had
	// marked the source banned — which is the other half of the same race.
	d := durationFor(st.offences)
	if d == permanent {
		d = permanentBanHorizon
	}
	st.banUntil = now.Add(d)
	// A new rung means a new ban that has yet to be written.
	st.banRecorded = false
	return st.offences, true
}

// markBanRecorded notes that the ban for the source's current rung reached the
// ban list. applyBan calls it after a successful put.
func (c *counters) markBanRecorded(key netip.Prefix) {
	c.mu.Lock()
	if st, ok := c.tbl[key]; ok {
		st.banRecorded = true
	}
	c.mu.Unlock()
}

// banRecorded reports whether the ban for the source's current rung was written.
func (c *counters) banRecorded(key netip.Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.tbl[key]; ok {
		return st.banRecorded
	}
	return false
}

// banWindow reports when the source's current rung ends, if it is still
// running.
func (c *counters) banWindow(key netip.Prefix) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if st, ok := c.tbl[key]; ok && !st.banUntil.IsZero() {
		return st.banUntil, true
	}
	return time.Time{}, false
}

// claimReissue is the re-issue path's one-shot ticket. When a source's rung is
// still running but its ban has gone from the list, exactly one of the requests
// that notice may write it again: the first caller flips banRecorded off and
// gets true; its siblings then read "not recorded yet", the signal that makes a
// burst stand down, until markBanRecorded closes the window after the put.
func (c *counters) claimReissue(key netip.Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.tbl[key]
	if !ok || !st.banRecorded {
		return false
	}
	st.banRecorded = false
	return true
}

// setDry records whether the source's last offence was a dry-run one. issueBan
// calls it after a fresh offence.
func (c *counters) setDry(key netip.Prefix, dry bool) {
	c.mu.Lock()
	if st, ok := c.tbl[key]; ok {
		st.dry = dry
	}
	c.mu.Unlock()
}

// ladderEntries returns every ladder position worth writing to the snapshot,
// sorted by key so that two calls with nothing changed in between compare equal.
//
// The lock is held for the copy of the ladder records only, as in recent: this
// is the lock every request takes. It is the janitor that calls this, once per
// tick, which is also how often sweep walks the same table.
func (c *counters) ladderEntries() []LadderEntry {
	c.mu.Lock()
	out := make([]LadderEntry, 0, 64)
	for k, st := range c.tbl {
		if st.offences <= 0 || st.dry {
			continue
		}
		out = append(out, LadderEntry{
			Key:         k.String(),
			Offences:    st.offences,
			LastOffence: st.lastOffence.UTC(),
			BanUntil:    st.banUntil.UTC(),
		})
	}
	c.mu.Unlock()

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// restoreLadder replays ladder positions read from the snapshot and reports how
// many it took. Like seed it takes the maximum, so it can never walk a live
// ladder backwards.
//
// It is not seed, on purpose. seed restores a ban that is in the list: it
// treats "no expiry" as permanent and marks the ban as recorded. An entry here
// is usually a ban that has ENDED, and through seed a missing expiry would
// become a hundred-year ban window, re-issued as a permanent ban at the
// source's next probe. Here a missing time stays missing, and the ban counts
// as recorded only while its window is still running: that is the case
// issueBan's re-issue path exists for, a rung in force whose ban has gone from
// the list.
//
// Decay is not applied here. The record keeps the times it was written with,
// and the next offence, or the next sweep, measures from those.
func (c *counters) restoreLadder(entries []LadderEntry, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	taken := 0
	for i := range entries {
		e := entries[i]
		if e.Offences <= 0 {
			continue
		}
		key, err := netip.ParsePrefix(e.Key)
		if err != nil {
			continue
		}
		st, known := c.tbl[key]
		if !known {
			// The cap holds here too. getLocked would evict to make room, and
			// what it evicts last are ladder records: the ones just restored.
			if len(c.tbl) >= c.max {
				break
			}
			st = c.getLocked(key, now)
		}
		if e.Offences > st.offences {
			st.offences = e.Offences
		}
		if e.LastOffence.After(st.lastOffence) {
			st.lastOffence = e.LastOffence
		}
		if e.BanUntil.After(st.banUntil) {
			st.banUntil = e.BanUntil
		}
		if st.banUntil.After(now) {
			st.banRecorded = true
		}
		taken++
	}
	return taken
}

// noteManualBan tells the ladder about an operator's ban without advancing it,
// exactly as seed() does when the same ban is replayed after a restart: the ban
// window moves to the manual ban's end, so the time served under it does not
// count as good behaviour, and the ban is in the list by definition. Like seed,
// it touches only a source that holds a ladder position; a manual ban on a
// source with no offences is not an offence either.
func (c *counters) noteManualBan(key netip.Prefix, expires, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()

	st, ok := c.tbl[key]
	if !ok || st.offences == 0 {
		return
	}
	if expires.IsZero() {
		expires = now.Add(permanentBanHorizon)
	}
	if expires.After(st.banUntil) {
		st.banUntil = expires
	}
	st.banRecorded = true
}

// quietSince reports the instant from which this source has had the opportunity
// to behave: the end of its last ban, or the last offence when that ban has not
// expired yet or there was none.
func (st *sourceState) quietSince() time.Time {
	if st.banUntil.After(st.lastOffence) {
		return st.banUntil
	}
	return st.lastOffence
}

// seed restores a ladder position from a ban that outlived the process.
//
// Bans persist and counters do not, so without this every restart hands the most
// persistent offenders a clean slate — and installing or upgrading the plugin
// REQUIRES a restart, so it happens routinely rather than rarely. A source whose
// stored ban says "offence 7" must come back at rung 7.
//
// Takes the maximum rather than overwriting, so replaying the ban list can never
// walk a live ladder backwards.
func (c *counters) seed(key netip.Prefix, offences int, created, expires, now time.Time) {
	if offences <= 0 {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	st := c.getLocked(key, now)
	if offences > st.offences {
		st.offences = offences
	}
	if created.After(st.lastOffence) {
		st.lastOffence = created
	}
	if expires.IsZero() {
		// A persisted permanent ban; see permanentBanHorizon.
		expires = now.Add(permanentBanHorizon)
	}
	if expires.After(st.banUntil) {
		st.banUntil = expires
	}
	// Seeded from a ban that is in the list by definition.
	st.banRecorded = true
}

// setMax changes the table cap, evicting at once if the table is already over
// it. Called when a configuration reload changes store.maxEntries, which used
// to resize the ban list and leave this table at its original cap.
func (c *counters) setMax(max int) {
	if max <= 0 {
		max = 50000
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.max = max
	if len(c.tbl) > c.max {
		c.evictLocked()
	}
}

// offences reports the current ladder position without advancing it.
func (c *counters) offences(key netip.Prefix) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	if st, ok := c.tbl[key]; ok {
		return st.offences
	}
	return 0
}

// forget drops all counters for a source. Used when an operator unbans by hand:
// leaving the ladder position behind would re-ban them at the next rung on the
// very next probe, which is not what "unblock" means to the person clicking it.
func (c *counters) forget(key netip.Prefix) {
	c.mu.Lock()
	delete(c.tbl, key)
	c.mu.Unlock()
}

// sweep drops records the detectors no longer need.
//
// A record with no ladder position is pure bucket state and goes once it has been
// idle for longer than idle. A record that HOLDS a ladder position is different:
// lastSeen means nothing for it, because a banned source never reaches the
// counters — ServeHTTP rejects it at the ban lookup, before any detector runs — so
// it is idle by construction for the whole of its ban. Sweeping on idleness alone
// deleted the rung while the ban was still being served. Every 24h ban therefore
// ended with the source back at rung 1, and the longer rungs were reachable only
// by re-offending inside the single janitor tick between the ban expiring and the
// sweep noticing. Measured on a live deployment: 86 of 87 sources that came back
// after a 24h ban came back at offence 1, and the one that reached rung 3 did so
// by re-offending exactly 24.00h after its previous ban.
//
// So a ladder record is kept while its ban runs, and then for as long as the
// ladder has rungs left to decay: one decay period per rung, measured from the
// moment the source could start behaving. Past that point decay would have
// emptied the ladder anyway, and the record goes on the ordinary idle rule. With
// decay disabled the position is meant to be kept, and it is; the table cap still
// bounds memory.
//
// Bucket state is kept for as long as it means something, too. badLeak and
// uaLeak are the leak intervals of the two distinct-item buckets, zero for a
// detector that is off. A bucket drains one item per interval, so at a leak of
// six hours fifteen remembered paths take four days to drain, and a source
// probing once every few hours is idle for longer than idle between probes.
// Swept on idleness alone, such a source started from nothing on every visit:
// the leak is the one setting that decides how slow a scanner may be, and past
// the idle period it silently stopped deciding anything.
func (c *counters) sweep(now time.Time, idle, decay, badLeak, uaLeak time.Duration) {
	if idle <= 0 {
		idle = time.Hour
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	cutoff := now.Add(-idle)
	for k, st := range c.tbl {
		if st.offences > 0 {
			if st.banUntil.After(now) || decay <= 0 {
				continue
			}
			if now.Before(st.quietSince().Add(time.Duration(st.offences) * decay)) {
				continue
			}
		}
		if st.bad.holds(now, badLeak) || st.ua.holds(now, uaLeak) {
			continue
		}
		if st.lastSeen.Before(cutoff) {
			delete(c.tbl, k)
		}
	}
}

// SourceEntry is one row of the tracked-source table, safe to hand to the admin
// API. A NAMED struct, and it carries copies of the scalars rather than the
// internal *sourceState: the caller must never hold a pointer into the table it
// no longer has the lock for, and Yaegi mangles structs that reach a response
// through an interface{}.
type SourceEntry struct {
	Key      string    `json:"key"`
	LastSeen time.Time `json:"lastSeen"`
	Offences int       `json:"offences"`
	BadPaths int       `json:"badPaths"`
}

// recent returns at most n tracked sources, most recently seen first.
//
// mu is the same lock every inbound request takes, so it is held ONLY for the
// scalar copy — never across the sort, and never across JSON encoding. That is
// also why this is a dedicated endpoint rather than part of the state payload the
// console polls every three seconds: at the default cap of 50000 sources, doing
// this on every poll would stall the proxy for as long as the console is open.
func (c *counters) recent(n int) ([]SourceEntry, int) {
	if n <= 0 {
		n = 50
	}

	c.mu.Lock()
	total := len(c.tbl)
	out := make([]SourceEntry, 0, total)
	for k, st := range c.tbl {
		out = append(out, SourceEntry{
			Key:      k.String(),
			LastSeen: st.lastSeen.UTC(),
			Offences: st.offences,
			BadPaths: len(st.bad.seen),
		})
	}
	c.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeen.Equal(out[j].LastSeen) {
			return out[i].Key < out[j].Key
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out, total
}

// size reports how many sources are being tracked.
func (c *counters) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.tbl)
}

// evicted reports how many records the cap has discarded.
func (c *counters) evicted() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictions
}

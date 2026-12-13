# Performance

Measured on Traefik v3.7.10 (the pinned version at the time; the figures have not
been re-taken since the pin moved to v3.8.0) with the example configuration,
`wrk -t4 -c50` inside the compose network:

| | req/s | avg latency |
|---|---|---|
| Baseline route, no middleware | 8790 | 5.7 ms |
| Through scanguard | 2760 | 18.9 ms |

So roughly a third of the raw proxy throughput. That is the price of an
interpreted plugin, and still five to ten times a "hundreds of requests per
second" workload. Traefik's memory was 75 MB with several thousand tracked
sources.

## Where the time goes

From `go test -bench .` (compiled, the median of five runs on an AMD EPYC 9645
virtual machine on 2026-12-13, with the defaults' 114 signatures and 42
user-agent patterns):

| | cost | note |
|---|---|---|
| Already-banned request | **975 ns**, 7 allocs | resolve, one map lookup, write a status |
| Client-IP resolution | 211 ns, 2 allocs | with four trusted-proxy CIDRs |
| Signature match | 9.1 µs | short subject, so cheap |
| User-agent match | 27 µs | **the dominant cost** |
| Clean request, end to end | 57 µs, 6 allocs | almost entirely the two matches |

An alternation with no literal prefix must attempt a match at every position, so
cost scales with subject length. That is why matching a 77-character browser
user-agent costs 3× more than matching a short path despite having fewer than
half the patterns.

The rule lists can grow without this moving much: the five rules added after
v0.3.0 changed the clean request by under 3%, which is inside the spread between
runs.

A literal pre-filter measures 3.2× faster interpreted, and is deliberately not
implemented; see the note in `matcher.go` for why a wrong pre-filter fails
silently in exactly the direction you cannot afford.

## Getting the throughput back

`detectors.userAgent.enabled: false` removes most of the cost, at the price of
catching self-identifying scanners only via their request paths. The crawler
policy (`detectors.userAgent.crawlers`) is a separate switch and keeps working;
its twelve patterns cost a fraction of the scanner list.

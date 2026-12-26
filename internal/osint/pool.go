package osint

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"math"
	"sort"
	"strings"
	"sync"

	"github.com/louiz7/ariadne/internal/telemetry"
)

// UAOverlap highlights two User-Agent families that shared underlying exit IPs (strong single-operator proof).
type UAOverlap struct {
	FamilyA     string `json:"family_a"`
	FamilyB     string `json:"family_b"`
	SharedIPs   int    `json:"shared_ip_hashes"`
	FamilyAIPs  int    `json:"family_a_ips"`
	FamilyBIPs  int    `json:"family_b_ips"`
}

// CostRange estimates attacker proxy spend for a given pricing model.
type CostRange struct {
	Model   string  `json:"model"`
	Unit    string  `json:"unit"`
	LowUSD  float64 `json:"low_usd"`
	HighUSD float64 `json:"high_usd"`
}

// CountBucket is a sorted label/count summary entry.
type CountBucket struct {
	Key   string `json:"key"`
	Count int    `json:"count"`
}

// UACarouselIP highlights a single exit IP rotating >=3 distinct User-Agents (typical of single-host exploit scanners).
type UACarouselIP struct {
	IPHash      string `json:"ip_hash"`
	IPPrefix    string `json:"ip_prefix,omitempty"`
	DistinctUAs int    `json:"distinct_user_agents"`
	Hits        int    `json:"hits"`
}

// Report is the aggregated passive OSINT and cost-attribution report for a telemetry capture.
type Report struct {
	TotalRequests          int            `json:"total_requests"`
	UniqueIPHashes         int            `json:"unique_ip_hashes"`
	UniquePrefixes         int            `json:"unique_prefixes"`
	UniqueJA4              int            `json:"unique_ja4"`
	UniqueUserAgents       int            `json:"unique_user_agents"`
	UniquenessRatio        float64        `json:"uniqueness_ratio"`
	EstimatedPoolSize      int            `json:"estimated_pool_size"` // 0 when collisions=0 (lower bound only)
	PoolSizeNote           string         `json:"pool_size_note"`
	ResponseBytes          int64          `json:"response_bytes"`
	BallastBytes           int64          `json:"ballast_bytes"`
	EstimatedWireBytes     int64          `json:"estimated_wire_bytes"` // includes estimated TLS/TCP/HTTP overhead
	EstimatedProxyGB       float64        `json:"estimated_proxy_gb"`   // includes ~12% proxy tunnel overhead
	DepthDistribution      map[int]int    `json:"depth_distribution"`
	BotStatusCounts        map[string]int `json:"bot_status_counts"`
	ProbeCategoryCounts    map[string]int `json:"probe_category_counts,omitempty"`
	SpoofSignalCounts      map[string]int `json:"spoof_signal_counts"`
	TopJA4                 []CountBucket  `json:"top_ja4"`
	TopUAFamilies          []CountBucket  `json:"top_ua_families"`
	UAOverlaps             []UAOverlap    `json:"ua_overlaps"`
	UACarouselIPs          []UACarouselIP `json:"ua_carousel_ips,omitempty"`
	NetworkClassCounts     map[string]int `json:"network_class_counts,omitempty"`
	TopCountries           []CountBucket  `json:"top_countries,omitempty"`
	TopASNs                []CountBucket  `json:"top_asns,omitempty"`
	EstimatedCosts         []CostRange    `json:"estimated_costs"`
}

// EstimatePoolSize solves U = M * (1 - exp(-n / M)) for proxy pool size M via bisection,
// given total draws n and observed unique exit IPs u.
// Returns 0 when u >= n (no collisions observed; pool size is unbounded above n).
func EstimatePoolSize(totalDraws, uniqueIPs int) int {
	if totalDraws <= 0 || uniqueIPs <= 0 || uniqueIPs >= totalDraws {
		return 0
	}
	n := float64(totalDraws)
	u := float64(uniqueIPs)
	lo := u
	hi := n * n // safe upper bound when collision rate is very small
	if hi < u*2 {
		hi = u * 2
	}
	for i := 0; i < 80; i++ {
		mid := 0.5 * (lo + hi)
		expectedU := mid * (1.0 - math.Exp(-n/mid))
		if expectedU < u {
			lo = mid
		} else {
			hi = mid
		}
	}
	return int(math.Round(0.5 * (lo + hi)))
}

// UAFamily collapses verbose browser version strings into coarse attribution families
// so cross-family IP overlaps surface cleanly (e.g. "spoofed:meta-externalagent" vs "chrome-windows").
func UAFamily(ev telemetry.Event) string {
	if ev.ClaimedBot != "" {
		if ev.BotStatus == string(BotStatusSpoofed) {
			return "spoofed:" + ev.ClaimedBot
		}
		return "bot:" + ev.ClaimedBot
	}
	ua := strings.ToLower(ev.UserAgent)
	switch {
	case ua == "":
		return "empty"
	case strings.Contains(ua, "firefox/"):
		return "firefox"
	case strings.Contains(ua, "edg/"):
		return "edge"
	case strings.Contains(ua, "chrome/") && strings.Contains(ua, "macintosh"):
		return "chrome-mac"
	case strings.Contains(ua, "chrome/") && strings.Contains(ua, "windows"):
		return "chrome-windows"
	case strings.Contains(ua, "chrome/") && strings.Contains(ua, "linux"):
		return "chrome-linux"
	case strings.Contains(ua, "chrome/"):
		return "chrome-other"
	case strings.Contains(ua, "python") || strings.Contains(ua, "httpx") || strings.Contains(ua, "scrapy"):
		return "python-http"
	case strings.Contains(ua, "curl/"):
		return "curl"
	case strings.Contains(ua, "go-http-client"):
		return "go-http"
	default:
		return "other"
	}
}

// AnalyzeJSONL parses JSONL telemetry events and produces a full proxy-pool OSINT & cost report.
// When enrichASN is true, unique /24 prefixes are passively resolved via Team Cymru DNS (max 10 concurrent lookups).
func AnalyzeJSONL(ctx context.Context, r io.Reader, enrichASN bool) (Report, error) {
	rep := Report{
		DepthDistribution:   make(map[int]int),
		BotStatusCounts:     make(map[string]int),
		ProbeCategoryCounts: make(map[string]int),
		SpoofSignalCounts:   make(map[string]int),
	}

	uniqueIPs := make(map[string]struct{})
	uniquePrefixes := make(map[string]int)
	uniqueUAs := make(map[string]struct{})
	ja4Counts := make(map[string]int)
	familyCounts := make(map[string]int)
	familyIPs := make(map[string]map[string]struct{})
	ipUAs := make(map[string]map[string]struct{})
	ipHitCount := make(map[string]int)
	ipPrefixMap := make(map[string]string)

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		ev, ok := parseTelemetryLine(line)
		if !ok {
			continue
		}
		rep.TotalRequests++
		rep.ResponseBytes += int64(ev.ResponseByte)
		rep.BallastBytes += int64(ev.BallastBytes)
		rep.DepthDistribution[ev.Depth]++
		if ev.BotStatus != "" {
			rep.BotStatusCounts[ev.BotStatus]++
		}
		if ev.ProbeCategory != "" {
			rep.ProbeCategoryCounts[ev.ProbeCategory]++
		}
		for _, sig := range ev.SpoofSignals {
			rep.SpoofSignalCounts[sig]++
		}
		if ev.IPHash != "" {
			uniqueIPs[ev.IPHash] = struct{}{}
			ipHitCount[ev.IPHash]++
			if ev.IPPrefix != "" && ev.IPPrefix != "unknown" {
				ipPrefixMap[ev.IPHash] = ev.IPPrefix
			}
			if ev.UserAgent != "" {
				if ipUAs[ev.IPHash] == nil {
					ipUAs[ev.IPHash] = make(map[string]struct{})
				}
				ipUAs[ev.IPHash][ev.UserAgent] = struct{}{}
			}
		}
		if ev.IPPrefix != "" && ev.IPPrefix != "unknown" {
			uniquePrefixes[ev.IPPrefix]++
		}
		if ev.UserAgent != "" {
			uniqueUAs[ev.UserAgent] = struct{}{}
		}
		if ev.JA4 != "" {
			ja4Counts[ev.JA4]++
		}
		fam := UAFamily(ev)
		familyCounts[fam]++
		if ev.IPHash != "" {
			if familyIPs[fam] == nil {
				familyIPs[fam] = make(map[string]struct{})
			}
			familyIPs[fam][ev.IPHash] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		return rep, err
	}

	rep.UniqueIPHashes = len(uniqueIPs)
	rep.UniquePrefixes = len(uniquePrefixes)
	rep.UniqueJA4 = len(ja4Counts)
	rep.UniqueUserAgents = len(uniqueUAs)
	if rep.TotalRequests > 0 {
		rep.UniquenessRatio = math.Round((float64(rep.UniqueIPHashes)/float64(rep.TotalRequests))*1000) / 1000
	}

	rep.EstimatedPoolSize = EstimatePoolSize(rep.TotalRequests, rep.UniqueIPHashes)
	switch {
	case rep.TotalRequests == 0:
		rep.PoolSizeNote = "no requests recorded"
	case rep.EstimatedPoolSize == 0:
		rep.PoolSizeNote = "100% unique IPs (0 collisions): pool size is significantly larger than sample"
	default:
		rep.PoolSizeNote = "birthday-paradox / mark-and-recapture estimate assuming uniform draws without churn"
	}

	// Estimated wire bytes: measured origin response bytes + ~8.5 KiB per request for
	// fresh TCP/TLS 1.3 handshake + HTTP request/response headers (empirical rotating-proxy baseline).
	const handshakeOverheadBytes = 8700
	rep.EstimatedWireBytes = rep.ResponseBytes + int64(rep.TotalRequests)*handshakeOverheadBytes
	// Add ~12% proxy-side CONNECT/DNS/tunnel overhead, decimal GB (1e9 bytes, industry proxy billing unit).
	rep.EstimatedProxyGB = math.Round((float64(rep.EstimatedWireBytes)*1.12/1e9)*1000) / 1000

	rep.TopJA4 = topBuckets(ja4Counts, 10)
	rep.TopUAFamilies = topBuckets(familyCounts, 10)
	rep.UAOverlaps = computeUAOverlaps(familyIPs)
	rep.UACarouselIPs = computeUACarousels(ipUAs, ipHitCount, ipPrefixMap)

	if enrichASN && len(uniquePrefixes) > 0 {
		enrichPrefixes(ctx, uniquePrefixes, &rep)
	}

	gb := rep.EstimatedProxyGB
	kReq := float64(rep.TotalRequests) / 1000.0
	rep.EstimatedCosts = []CostRange{
		{Model: "Datacenter / ISP Rotating", Unit: "$0.50-$2.00/GB", LowUSD: round2(gb * 0.50), HighUSD: round2(gb * 2.00)},
		{Model: "Budget Global Residential (P2P)", Unit: "$1.50-$3.00/GB", LowUSD: round2(gb * 1.50), HighUSD: round2(gb * 3.00)},
		{Model: "Standard Residential Proxy", Unit: "$3.00-$8.00/GB", LowUSD: round2(gb * 3.00), HighUSD: round2(gb * 8.00)},
		{Model: "Mobile 4G/5G Rotating", Unit: "$10.00-$20.00/GB", LowUSD: round2(gb * 10.0), HighUSD: round2(gb * 20.0)},
		{Model: "Managed Web Unlocker / Scraping API", Unit: "$1.00-$5.00/1k req", LowUSD: round2(kReq * 1.00), HighUSD: round2(kReq * 5.00)},
	}
	return rep, nil
}

// parseTelemetryLine ingests both native Ariadne snake_case JSONL events and generic
// structured trap-log lines (camelCase ipHash / ipPrefix / userAgent / trapId).
func parseTelemetryLine(line string) (telemetry.Event, bool) {
	// Skip non-JSON stdout prefixes if logs are piped directly from container runtimes.
	if idx := strings.IndexByte(line, '{'); idx > 0 {
		line = line[idx:]
	}
	if !strings.HasPrefix(line, "{") {
		return telemetry.Event{}, false
	}
	var ev telemetry.Event
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return telemetry.Event{}, false
	}
	if ev.IPHash != "" || ev.Action != "" || ev.JA4 != "" {
		return ev, true
	}
	var alt struct {
		IPHash    string `json:"ipHash"`
		IPPrefix  string `json:"ipPrefix"`
		UserAgent string `json:"userAgent"`
		TrapID    string `json:"trapId"`
		Method    string `json:"method"`
		Path      string `json:"path"`
	}
	if err := json.Unmarshal([]byte(line), &alt); err != nil {
		return telemetry.Event{}, false
	}
	if alt.IPHash == "" && alt.TrapID == "" {
		return telemetry.Event{}, false
	}
	ev.IPHash = alt.IPHash
	ev.IPPrefix = alt.IPPrefix
	ev.UserAgent = alt.UserAgent
	if ev.Method == "" {
		ev.Method = alt.Method
	}
	if ev.Path == "" {
		ev.Path = alt.Path
	}
	if ev.ProbeCategory == "" && alt.TrapID != "" {
		ev.ProbeCategory = alt.TrapID
	}
	return ev, true
}

func computeUAOverlaps(familyIPs map[string]map[string]struct{}) []UAOverlap {
	names := make([]string, 0, len(familyIPs))
	for k := range familyIPs {
		names = append(names, k)
	}
	sort.Strings(names)

	var overlaps []UAOverlap
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			a, b := names[i], names[j]
			setA, setB := familyIPs[a], familyIPs[b]
			shared := 0
			if len(setA) <= len(setB) {
				for ip := range setA {
					if _, ok := setB[ip]; ok {
						shared++
					}
				}
			} else {
				for ip := range setB {
					if _, ok := setA[ip]; ok {
						shared++
					}
				}
			}
			if shared > 0 {
				overlaps = append(overlaps, UAOverlap{
					FamilyA:    a,
					FamilyB:    b,
					SharedIPs:  shared,
					FamilyAIPs: len(setA),
					FamilyBIPs: len(setB),
				})
			}
		}
	}
	sort.Slice(overlaps, func(i, j int) bool {
		if overlaps[i].SharedIPs != overlaps[j].SharedIPs {
			return overlaps[i].SharedIPs > overlaps[j].SharedIPs
		}
		return overlaps[i].FamilyA < overlaps[j].FamilyA
	})
	if len(overlaps) > 15 {
		overlaps = overlaps[:15]
	}
	return overlaps
}

func computeUACarousels(ipUAs map[string]map[string]struct{}, ipHits map[string]int, ipPrefixes map[string]string) []UACarouselIP {
	var out []UACarouselIP
	for ipHash, uas := range ipUAs {
		if len(uas) >= 3 {
			out = append(out, UACarouselIP{
				IPHash:      ipHash,
				IPPrefix:    ipPrefixes[ipHash],
				DistinctUAs: len(uas),
				Hits:        ipHits[ipHash],
			})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].DistinctUAs != out[j].DistinctUAs {
			return out[i].DistinctUAs > out[j].DistinctUAs
		}
		return out[i].Hits > out[j].Hits
	})
	if len(out) > 15 {
		out = out[:15]
	}
	return out
}

func enrichPrefixes(ctx context.Context, prefixes map[string]int, rep *Report) {
	resolver := NewBGPResolver()
	rep.NetworkClassCounts = make(map[string]int)
	countryCounts := make(map[string]int)
	asnCounts := make(map[string]int)

	type item struct {
		prefix string
		hits   int
	}
	items := make([]item, 0, len(prefixes))
	for p, h := range prefixes {
		items = append(items, item{prefix: p, hits: h})
	}
	// Cap passive DNS lookups to top 200 prefixes to stay polite to public DNS resolvers.
	sort.Slice(items, func(i, j int) bool { return items[i].hits > items[j].hits })
	if len(items) > 200 {
		items = items[:200]
	}

	sem := make(chan struct{}, 10)
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, it := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func(it item) {
			defer wg.Done()
			defer func() { <-sem }()
			info := resolver.LookupPrefix(ctx, it.prefix)
			mu.Lock()
			rep.NetworkClassCounts[info.NetworkClass] += it.hits
			if info.Country != "" {
				countryCounts[info.Country] += it.hits
			}
			if info.ASN != "" {
				label := info.ASN
				if info.OrgName != "" {
					label += " (" + info.OrgName + ")"
				}
				asnCounts[label] += it.hits
			}
			mu.Unlock()
		}(it)
	}
	wg.Wait()

	rep.TopCountries = topBuckets(countryCounts, 12)
	rep.TopASNs = topBuckets(asnCounts, 12)
}

func topBuckets(m map[string]int, limit int) []CountBucket {
	out := make([]CountBucket, 0, len(m))
	for k, v := range m {
		out = append(out, CountBucket{Key: k, Count: v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Key < out[j].Key
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

package osint

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"

	"github.com/louiz7/ariadne/internal/telemetry"
)

func TestBotVerifierSeparatesVerifiedMetaFromSpoofedScraper(t *testing.T) {
	v := NewDefaultBotVerifier(false)
	ctx := context.Background()

	// Genuine Meta AS32934 IP with clean meta-externalagent UA -> verified_bot
	if got := v.Classify(ctx, netip.MustParseAddr("57.141.10.14"), "meta-externalagent", nil); got != BotStatusVerified {
		t.Fatalf("expected verified_bot for Meta CIDR, got %q", got)
	}
	// Residential IP claiming meta-externalagent -> spoofed_bot
	if got := v.Classify(ctx, netip.MustParseAddr("186.189.90.203"), "meta-externalagent", nil); got != BotStatusSpoofed {
		t.Fatalf("expected spoofed_bot for non-Meta IP, got %q", got)
	}
	// Hybrid Chrome+meta-externalagent signal -> spoofed_bot even if CIDR unknown
	if got := v.Classify(ctx, netip.MustParseAddr("57.141.10.14"), "meta-externalagent", []string{"hybrid_browser_bot_ua"}); got != BotStatusSpoofed {
		t.Fatalf("expected spoofed_bot for hybrid UA signal, got %q", got)
	}
}

func TestEstimatePoolSizeAccuracy(t *testing.T) {
	// Ground truth: M = 100_000, n = 40_000 -> expected unique U = 100000 * (1 - exp(-0.4)) ≈ 32968
	est := EstimatePoolSize(40_000, 32_968)
	if est < 98_000 || est > 102_000 {
		t.Fatalf("expected pool estimate near 100000, got %d", est)
	}
	if est0 := EstimatePoolSize(500, 500); est0 != 0 {
		t.Fatalf("expected 0 when no collisions, got %d", est0)
	}
}

func TestAnalyzeJSONLDetectsUAOverlapAndCosts(t *testing.T) {
	events := []telemetry.Event{
		{IPHash: "aaaa1111aaaa1111", IPPrefix: "198.51.100.0/24", Depth: 4, ResponseByte: 1048576, BallastBytes: 1048576, UserAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/153.0.0.0", JA4: "t13d1516h2_abc_def", BotStatus: "unverified"},
		{IPHash: "aaaa1111aaaa1111", IPPrefix: "198.51.100.0/24", Depth: 3, ResponseByte: 524288, BallastBytes: 524288, UserAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/159.0.0.0 (compatible; meta-externalagent/1.1)", ClaimedBot: "meta-externalagent", BotStatus: "spoofed_bot", SpoofSignals: []string{"hybrid_browser_bot_ua"}, JA4: "t13d1516h2_abc_def"},
		{IPHash: "bbbb2222bbbb2222", IPPrefix: "203.0.113.0/24", Depth: 4, ResponseByte: 1048576, BallastBytes: 1048576, UserAgent: "Mozilla/5.0 (Windows NT 10.0) Chrome/153.0.0.0", JA4: "t13d1516h2_abc_def", BotStatus: "unverified"},
	}
	var sb strings.Builder
	for _, e := range events {
		b, _ := json.Marshal(e)
		sb.Write(b)
		sb.WriteByte('\n')
	}

	rep, err := AnalyzeJSONL(context.Background(), strings.NewReader(sb.String()), false)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if rep.TotalRequests != 3 || rep.UniqueIPHashes != 2 {
		t.Fatalf("unexpected counts: total=%d unique=%d", rep.TotalRequests, rep.UniqueIPHashes)
	}
	if len(rep.UAOverlaps) != 1 || rep.UAOverlaps[0].SharedIPs != 1 {
		t.Fatalf("expected 1 UA overlap with 1 shared IP, got %+v", rep.UAOverlaps)
	}
	if rep.BotStatusCounts["spoofed_bot"] != 1 {
		t.Fatalf("expected 1 spoofed_bot, got %+v", rep.BotStatusCounts)
	}
	if rep.EstimatedProxyGB <= 0 || len(rep.EstimatedCosts) == 0 {
		t.Fatalf("expected populated cost model, got GB=%v costs=%+v", rep.EstimatedProxyGB, rep.EstimatedCosts)
	}
}

func TestAnalyzeJSONLDetectsSingleIPUACarousel(t *testing.T) {
	events := []telemetry.Event{
		{IPHash: "cccc3333cccc3333", IPPrefix: "198.51.100.0/24", UserAgent: "UA-1", ProbeCategory: "cms_rce_probe"},
		{IPHash: "cccc3333cccc3333", IPPrefix: "198.51.100.0/24", UserAgent: "UA-2", ProbeCategory: "cms_rce_probe"},
		{IPHash: "cccc3333cccc3333", IPPrefix: "198.51.100.0/24", UserAgent: "UA-3", ProbeCategory: "secret_harvest"},
	}
	var sb strings.Builder
	for _, e := range events {
		b, _ := json.Marshal(e)
		sb.Write(b)
		sb.WriteByte('\n')
	}
	rep, err := AnalyzeJSONL(context.Background(), strings.NewReader(sb.String()), false)
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if len(rep.UACarouselIPs) != 1 || rep.UACarouselIPs[0].DistinctUAs != 3 {
		t.Fatalf("expected 1 UA carousel IP with 3 distinct UAs, got %+v", rep.UACarouselIPs)
	}
	if rep.ProbeCategoryCounts["cms_rce_probe"] != 2 || rep.ProbeCategoryCounts["secret_harvest"] != 1 {
		t.Fatalf("unexpected probe category counts: %+v", rep.ProbeCategoryCounts)
	}
}

func TestClassifyNetworkOrg(t *testing.T) {
	if got := ClassifyNetworkOrg("Mega Cable, S.A. de C.V."); got != "residential_isp" {
		t.Fatalf("expected residential_isp, got %q", got)
	}
	if got := ClassifyNetworkOrg("Leaseweb Deutschland GmbH"); got != "datacenter" {
		t.Fatalf("expected datacenter, got %q", got)
	}
	if got := ClassifyNetworkOrg("Vodafone Albania Sh.A."); got != "mobile" {
		t.Fatalf("expected mobile, got %q", got)
	}
}

func TestAnalyzeJSONLIngestsCamelCaseStructuredTrapLogs(t *testing.T) {
	raw := strings.Join([]string{
		`not json noise line`,
		`2026-12-26T18:00:00Z {"event":"security_trap_triggered","trapId":"decoy_crawler_labyrinth","ipHash":"aaaa1111bbbb2222","ipPrefix":"198.51.100.0/24","userAgent":"Mozilla/5.0 (Windows NT 10.0) Chrome/140.0","method":"GET","path":"/trap"}`,
		`{"event":"security_trap_triggered","trapId":"decoy_crawler_labyrinth","ipHash":"aaaa1111bbbb2222","ipPrefix":"198.51.100.0/24","userAgent":"curl/8.7.1","method":"GET","path":"/trap/1"}`,
	}, "\n")
	rep, err := AnalyzeJSONL(context.Background(), strings.NewReader(raw), false)
	if err != nil {
		t.Fatalf("analyze camelCase logs: %v", err)
	}
	if rep.TotalRequests != 2 || rep.UniqueIPHashes != 1 || rep.UniquePrefixes != 1 {
		t.Fatalf("unexpected camelCase report counts: %+v", rep)
	}
	if rep.ProbeCategoryCounts["decoy_crawler_labyrinth"] != 2 {
		t.Fatalf("expected trapId mapped to ProbeCategoryCounts, got %+v", rep.ProbeCategoryCounts)
	}
}

package labyrinth

import (
	"bytes"
	"compress/gzip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGeneratorDeterministicAndSafeDefaults(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	g := NewGenerator(Config{BasePath: "/archive"}) // BallastEnabled defaults to false

	p1 := g.Render("/archive/shard-index/abc<script>", "4", true, now)
	p2 := g.Render("/archive/shard-index/abc<script>", "4", true, now)

	if p1.HTML != p2.HTML || p1.NodeID != p2.NodeID {
		t.Fatal("expected deterministic HTML output")
	}
	if p1.BallastBytes != 0 {
		t.Fatalf("expected 0 ballast by default, got %d", p1.BallastBytes)
	}
	if strings.Contains(p1.HTML, "<script") {
		t.Fatal("unsafe script tag leaked into HTML")
	}
	re := regexp.MustCompile(`/archive/[a-z-]+/[a-f0-9]+\?d=5`)
	if matches := re.FindAllString(p1.HTML, -1); len(matches) != DefaultBranchFactor {
		t.Fatalf("expected %d child links, got %d", DefaultBranchFactor, len(matches))
	}
}

func TestGeneratorBallastTiersOrderingAndCaps(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	g := NewGenerator(Config{
		BasePath:       "/archive",
		BallastEnabled: true,
		MinuteCapBytes: 3 * 1024 * 1024,
		DailyCapBytes:  10 * 1024 * 1024,
	})

	d1 := g.Render("/archive/a", "1", true, now)
	d2 := g.Render("/archive/a", "2", true, now)
	d3 := g.Render("/archive/a", "3", true, now)
	d4 := g.Render("/archive/a", "4", true, now)
	if d1.BallastBytes != 0 || d2.BallastBytes != 128*1024 || d3.BallastBytes != 512*1024 || d4.BallastBytes != 1024*1024 {
		t.Fatalf("unexpected ballast tiers: d1=%d d2=%d d3=%d d4=%d", d1.BallastBytes, d2.BallastBytes, d3.BallastBytes, d4.BallastBytes)
	}

	// Child links must appear before the ballast block.
	ballastIdx := strings.Index(d4.HTML, "archive_block_b64=")
	if ballastIdx <= 0 {
		t.Fatal("expected archive_block_b64 in d4 HTML")
	}
	re := regexp.MustCompile(`/archive/[a-z-]+/[a-f0-9]+\?d=5`)
	if matches := re.FindAllString(d4.HTML[:ballastIdx], -1); len(matches) != DefaultBranchFactor {
		t.Fatalf("expected %d links before ballast, got %d", DefaultBranchFactor, len(matches))
	}

	// Verify gzip resistance (>750 KiB compressed for 1 MiB random Base64).
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(d4.HTML))
	_ = zw.Close()
	if gz.Len() < 750*1024 {
		t.Fatalf("expected incompressible ballast >750 KiB gzipped, got %d", gz.Len())
	}

	// Minute cap enforcement & 60s reset.
	gCap := NewGenerator(Config{
		BasePath:       "/archive",
		BallastEnabled: true,
		MinuteCapBytes: 1024 * 1024,
		DailyCapBytes:  2 * 1024 * 1024,
	})
	first := gCap.Render("/archive/m1", "4", true, now)
	second := gCap.Render("/archive/m2", "4", true, now.Add(5*time.Second))
	nextMin := gCap.Render("/archive/m3", "4", true, now.Add(time.Minute))
	dayExhausted := gCap.Render("/archive/m4", "4", true, now.Add(2*time.Minute))
	nextDay := gCap.Render("/archive/m5", "4", true, now.Add(24*time.Hour))

	if first.BallastBytes != 1024*1024 || second.BallastBytes != 0 || nextMin.BallastBytes != 1024*1024 || dayExhausted.BallastBytes != 0 || nextDay.BallastBytes != 1024*1024 {
		t.Fatalf("cap enforcement mismatch: %d %d %d %d %d",
			first.BallastBytes, second.BallastBytes, nextMin.BallastBytes, dayExhausted.BallastBytes, nextDay.BallastBytes)
	}
}

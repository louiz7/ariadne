package labyrinth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"html"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxDepth              = 99_999
	DefaultBranchFactor   = 24
	DefaultBallastMaxByte = 1024 * 1024             // 1 MiB
	DefaultMinuteCapBytes = 60 * 1024 * 1024        // 60 MiB/min (~1 MiB/s)
	DefaultDailyCapBytes  = 50 * 1024 * 1024 * 1024 // 50 GiB/day
	ballastPoolExtraBytes = 4096
)

var sections = []string{
	"shard-index",
	"manifest-archive",
	"snapshot-catalog",
	"replication-trace",
	"checksum-ledger",
	"partition-log",
}

var titles = []string{
	"Distributed Archive Partition Manifest",
	"Read-Only Telemetry Snapshot Catalog",
	"Synthetic Replication Checksum Index",
	"Stateless Diagnostic Shard Directory",
}

var paragraphs = []string{
	"Read-only partition snapshot indexed for deterministic traversal verification. Follow linked shard directories below to inspect child manifest digests.",
	"Automated archive verification confirmed synthetic block checksums across mirrored read replicas. No production or personal records exist on this research sensor.",
	"This endpoint is part of a stateless crawler research labyrinth. Every child link is derived deterministically from SHA-256 without database or disk storage.",
}

// Config controls deterministic page generation and optional bandwidth ballast guardrails.
type Config struct {
	BasePath        string // e.g. "/archive"
	BranchFactor    int    // child links per page (default 24, clamped [4, 40])
	BallastEnabled  bool   // false by default for safe low-egress passive research
	MinuteCapBytes  int64  // hard global ballast cap per minute
	DailyCapBytes   int64  // hard global ballast cap per 24h
}

// PageResult is the rendered HTML document and metadata for a single labyrinth hop.
type PageResult struct {
	HTML         string
	Depth        int
	NodeID       string
	BallastBytes int
}

// Generator produces stateless deterministic HTML labyrinth pages with thread-safe ballast caps.
type Generator struct {
	cfg Config

	poolOnce    sync.Once
	ballastPool string

	mu            sync.Mutex
	dayStart      time.Time
	dayUsed       int64
	minuteStart   time.Time
	minuteUsed    int64
}

// NewGenerator constructs a hardened labyrinth Generator with safe defaults.
func NewGenerator(cfg Config) *Generator {
	if cfg.BasePath == "" {
		cfg.BasePath = "/archive"
	}
	cfg.BasePath = "/" + strings.Trim(cfg.BasePath, "/")
	if cfg.BranchFactor <= 0 {
		cfg.BranchFactor = DefaultBranchFactor
	}
	if cfg.BranchFactor < 4 {
		cfg.BranchFactor = 4
	}
	if cfg.BranchFactor > 40 {
		cfg.BranchFactor = 40
	}
	if cfg.MinuteCapBytes <= 0 {
		cfg.MinuteCapBytes = DefaultMinuteCapBytes
	}
	if cfg.DailyCapBytes <= 0 {
		cfg.DailyCapBytes = DefaultDailyCapBytes
	}
	return &Generator{cfg: cfg}
}

func (g *Generator) getBallastPool() string {
	g.poolOnce.Do(func() {
		rawLen := ((DefaultBallastMaxByte + ballastPoolExtraBytes) * 3) / 4 + 3
		buf := make([]byte, rawLen)
		if _, err := rand.Read(buf); err != nil {
			panic("crypto/rand unavailable: " + err.Error())
		}
		g.ballastPool = base64.StdEncoding.EncodeToString(buf)
	})
	return g.ballastPool
}

func targetBallastBytes(depth int) int {
	switch {
	case depth >= 4:
		return DefaultBallastMaxByte
	case depth == 3:
		return 512 * 1024
	case depth == 2:
		return 128 * 1024
	default:
		return 0
	}
}

func (g *Generator) reserveBallast(requested int, now time.Time) int {
	if !g.cfg.BallastEnabled || requested <= 0 {
		return 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.dayStart.IsZero() || now.Sub(g.dayStart) >= 24*time.Hour {
		g.dayStart = now
		g.dayUsed = 0
	}
	if g.minuteStart.IsZero() || now.Sub(g.minuteStart) >= time.Minute {
		g.minuteStart = now
		g.minuteUsed = 0
	}
	remDay := g.cfg.DailyCapBytes - g.dayUsed
	remMin := g.cfg.MinuteCapBytes - g.minuteUsed
	rem := remDay
	if remMin < rem {
		rem = remMin
	}
	if rem <= 0 {
		return 0
	}
	granted := int64(requested)
	if granted > rem {
		granted = rem
	}
	g.dayUsed += granted
	g.minuteUsed += granted
	return int(granted)
}

func sanitizePath(raw string, fallback string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw) && b.Len() < 120; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '/' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return fallback
	}
	return b.String()
}

func seedBytes(label string) [32]byte {
	return sha256.Sum256([]byte("ariadne-node:" + label))
}

func seedInt(label string, maxExclusive int) int {
	if maxExclusive <= 1 {
		return 0
	}
	s := seedBytes(label)
	return int(binary.BigEndian.Uint32(s[:4]) % uint32(maxExclusive))
}

// Render generates a deterministic HTML page for the requested path and depth.
// Child links are always emitted before any optional Base64 ballast block.
func (g *Generator) Render(rawPath string, depthParam string, allowBallast bool, now time.Time) PageResult {
	cleanPath := sanitizePath(rawPath, g.cfg.BasePath)
	depth, err := strconv.Atoi(strings.TrimSpace(depthParam))
	if err != nil || depth < 0 {
		depth = 0
	}
	if depth > MaxDepth {
		depth = MaxDepth
	}

	nodeSeed := fmt.Sprintf("%s:d%d", cleanPath, depth)
	nodeHash := seedBytes(nodeSeed)
	nodeID := hex.EncodeToString(nodeHash[:6])
	title := titles[seedInt("title:"+nodeSeed, len(titles))]

	tableRows := g.cfg.BranchFactor / 2
	listLinks := g.cfg.BranchFactor - tableRows

	var b strings.Builder
	b.Grow(8192)
	b.WriteString("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n")
	b.WriteString("  <meta charset=\"utf-8\" />\n")
	b.WriteString("  <meta name=\"robots\" content=\"noindex, nofollow, noarchive\" />\n")
	fmt.Fprintf(&b, "  <title>%s — Node %s (Depth %d)</title>\n", html.EscapeString(title), html.EscapeString(nodeID), depth)
	b.WriteString("  <style>body{font-family:ui-monospace,monospace;margin:24px;color:#1f2937;background:#f8fafc;line-height:1.5}table{border-collapse:collapse;width:100%;margin:16px 0;background:#fff;font-size:13px}th,td{border:1px solid #cbd5e1;padding:6px 10px;text-align:left}th{background:#e2e8f0}pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px;overflow-x:auto;font-size:12px}</style>\n")
	b.WriteString("</head>\n<body>\n")
	fmt.Fprintf(&b, "  <h1>%s</h1>\n", html.EscapeString(title))
	fmt.Fprintf(&b, "  <p><strong>Node:</strong> <code>%s</code> &middot; <strong>Depth:</strong> %d &middot; <strong>Path:</strong> <code>%s</code></p>\n",
		html.EscapeString(nodeID), depth, html.EscapeString(cleanPath))
	for i := 0; i < 2; i++ {
		p := paragraphs[(depth+i)%len(paragraphs)]
		fmt.Fprintf(&b, "  <p>%s</p>\n", html.EscapeString(p))
	}

	b.WriteString("  <h2>Partition Checksum Table</h2>\n  <table><thead><tr><th>Shard Ref</th><th>Region</th><th>Digest</th><th>Status</th></tr></thead><tbody>\n")
	for i := 0; i < tableRows; i++ {
		rowSeed := fmt.Sprintf("%s:row:%d", nodeSeed, i)
		h := seedBytes(rowSeed)
		ref := "SHARD-" + strings.ToUpper(hex.EncodeToString(h[:4]))
		sec := sections[seedInt("sec:"+rowSeed, len(sections))]
		slug := hex.EncodeToString(h[4:11])
		href := fmt.Sprintf("%s/%s/%s?d=%d", g.cfg.BasePath, sec, slug, depth+1)
		digest := hex.EncodeToString(h[11:19])
		fmt.Fprintf(&b, "    <tr><td><a href=\"%s\" rel=\"nofollow\">%s</a></td><td>shard-%02d</td><td><code>%s</code></td><td>archived</td></tr>\n",
			html.EscapeString(href), html.EscapeString(ref), (i%8)+1, digest)
	}
	b.WriteString("  </tbody></table>\n")

	fmt.Fprintf(&b, "  <h2>Linked Child Partitions (Depth %d)</h2>\n  <ul>\n", depth+1)
	for j := 0; j < listLinks; j++ {
		linkSeed := fmt.Sprintf("%s:branch:%d", nodeSeed, j)
		h := seedBytes(linkSeed)
		sec := sections[(j+depth)%len(sections)]
		slug := hex.EncodeToString(h[:8])
		href := fmt.Sprintf("%s/%s/%s?d=%d", g.cfg.BasePath, sec, slug, depth+1)
		fmt.Fprintf(&b, "    <li><a href=\"%s\" rel=\"nofollow\">%s / partition-%s (depth %d)</a></li>\n",
			html.EscapeString(href), html.EscapeString(sec), slug[:6], depth+1)
	}
	b.WriteString("  </ul>\n")

	ballastBytes := 0
	if allowBallast {
		ballastBytes = g.reserveBallast(targetBallastBytes(depth), now)
	}
	b.WriteString("  <h2>Synthetic Envelope Checksum</h2>\n")
	fmt.Fprintf(&b, "  <pre>node=%s\ndepth=%d\ndigest_sha256=%s", html.EscapeString(nodeID), depth, hex.EncodeToString(nodeHash[:]))
	if ballastBytes > 0 {
		pool := g.getBallastPool()
		offset := seedInt("ballast:"+nodeSeed, ballastPoolExtraBytes)
		b.WriteString("\narchive_block_b64=")
		b.WriteString(pool[offset : offset+ballastBytes])
	}
	b.WriteString("</pre>\n</body>\n</html>\n")

	return PageResult{
		HTML:         b.String(),
		Depth:        depth,
		NodeID:       nodeID,
		BallastBytes: ballastBytes,
	}
}

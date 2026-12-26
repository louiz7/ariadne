package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/louiz7/ariadne/internal/fingerprint"
	"github.com/louiz7/ariadne/internal/labyrinth"
	"github.com/louiz7/ariadne/internal/osint"
	"github.com/louiz7/ariadne/internal/telemetry"
)

type connCtxKey struct{}

const (
	maxTrackedIPs   = 4096
	defaultBurstMax = 60
	maxBodyBytes    = 4096
)

// Config configures the hardened Ariadne passive research sensor HTTP/HTTPS server.
type Config struct {
	ListenAddr       string
	TLSCertFile      string
	TLSKeyFile       string
	BasePath         string
	TrustedProxies   []netip.Prefix // explicit proxy CIDRs allowed to supply X-Forwarded-For
	BurstPerIPPerMin int
	EnableFCrDNS     bool
	EnableTarpit     bool   // opt-in concurrency-capped micro-tarpit (150-650ms, max 10 concurrent)
	EnableDecoyAPI   bool   // opt-in SHA-256 PoW decoy API endpoints under <base-path>/api/*
	PoWDifficulty    int    // SHA-256 leading hex zeros for decoy PoW challenge (1..5, default 4)
	CanaryToken      string // optional >=16-char canary Bearer token (constant-time check)
	Labyrinth        labyrinth.Config
}

type ipWindow struct {
	start time.Time
	hits  int
}

// Sensor wires together JA4/JA4H fingerprinting, verified-bot filtering, labyrinth rendering, and telemetry.
type Sensor struct {
	cfg        Config
	gen        *labyrinth.Generator
	verifier   *osint.BotVerifier
	logger     *telemetry.Logger
	mux        *http.ServeMux
	nowFn      func() time.Time
	signingKey []byte
	tarpitSem  chan struct{}

	mu      sync.Mutex
	windows map[netip.Addr]*ipWindow
}

// New constructs a hardened Sensor with an isolated ServeMux (never uses http.DefaultServeMux).
func New(cfg Config, logger *telemetry.Logger) *Sensor {
	if cfg.BasePath == "" {
		cfg.BasePath = "/archive"
	}
	cfg.BasePath = "/" + strings.Trim(cfg.BasePath, "/")
	if cfg.BurstPerIPPerMin <= 0 {
		cfg.BurstPerIPPerMin = defaultBurstMax
	}
	cfg.Labyrinth.BasePath = cfg.BasePath

	s := &Sensor{
		cfg:        cfg,
		gen:        labyrinth.NewGenerator(cfg.Labyrinth),
		verifier:   osint.NewDefaultBotVerifier(cfg.EnableFCrDNS),
		logger:     logger,
		mux:        http.NewServeMux(),
		nowFn:      time.Now,
		signingKey: newRandomSecret(),
		tarpitSem:  make(chan struct{}, maxConcurrentTarpit),
		windows:    make(map[netip.Addr]*ipWindow),
	}
	s.mux.HandleFunc("/robots.txt", s.handleRobots)
	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc(cfg.BasePath, s.handleLabyrinth)
	s.mux.HandleFunc(cfg.BasePath+"/", s.handleLabyrinth)
	s.mux.HandleFunc("/", s.handleRoot)
	return s
}

// Handler returns the sensor's http.Handler for testing or custom server embedding.
func (s *Sensor) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
		s.mux.ServeHTTP(w, r)
	})
}

// NewHTTPServer builds a hardened *http.Server with explicit timeouts, MaxHeaderBytes, and JA4 ConnContext.
func (s *Sensor) NewHTTPServer() *http.Server {
	return &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connCtxKey{}, c)
		},
	}
}

// ListenAndServe runs HTTP or native JA4-enabled HTTPS depending on whether TLSCertFile/TLSKeyFile are set.
func (s *Sensor) ListenAndServe() error {
	srv := s.NewHTTPServer()
	rawLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return err
	}
	if s.cfg.TLSCertFile != "" && s.cfg.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(s.cfg.TLSCertFile, s.cfg.TLSKeyFile)
		if err != nil {
			_ = rawLn.Close()
			return err
		}
		ja4Ln := &fingerprint.JA4Listener{Listener: rawLn}
		tlsCfg := &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"h2", "http/1.1"},
		}
		return srv.Serve(tls.NewListener(ja4Ln, tlsCfg))
	}
	return srv.Serve(rawLn)
}

func (s *Sensor) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

func (s *Sensor) handleRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = fmt.Fprintf(w, "User-agent: *\nDisallow: %s\nDisallow: %s/\n", s.cfg.BasePath, s.cfg.BasePath)
}

func (s *Sensor) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		// Passively observe automated probes (e.g. /.env, /.anthropic/config.json, /mcp, /graphql)
		// while returning a clean 404 Not Found with strict security headers.
		now := s.nowFn().UTC()
		clientIP := s.resolveClientIP(r)
		var tlsInfo fingerprint.ClientHelloInfo
		if conn, ok := r.Context().Value(connCtxKey{}).(net.Conn); ok {
			tlsInfo = fingerprint.ExtractClientHello(conn)
		}
		httpFP := fingerprint.ComputeJA4H(r, tlsInfo)
		botStatus := s.verifier.Classify(r.Context(), clientIP, httpFP.ClaimedBot, httpFP.SpoofSignals)
		leakedPrefixes, leakedRaw := s.extractLeakedForLog(r, clientIP)
		setSecurityHeaders(w)
		http.NotFound(w, r)
		s.emit(clientIP, telemetry.Event{
			Timestamp:      now,
			Method:         r.Method,
			Path:           truncatePath(r.URL.Path),
			Status:         http.StatusNotFound,
			UserAgent:      truncateUA(r.UserAgent()),
			JA4:            tlsInfo.JA4,
			JA4H:           httpFP.JA4H,
			TLSVersion:     tlsInfo.TLSVersion,
			ALPN:           tlsInfo.ALPN,
			ClaimedBot:     httpFP.ClaimedBot,
			BotStatus:      string(botStatus),
			ProbeCategory:  fingerprint.ClassifyProbeCategory(r.Method, r.URL.Path, s.cfg.BasePath),
			LeakedPrefixes: leakedPrefixes,
			LeakedRawIPs:   leakedRaw,
			SpoofSignals:   httpFP.SpoofSignals,
			Action:         "probe_404",
		})
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	safeBase := html.EscapeString(s.cfg.BasePath)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="robots" content="noindex, nofollow" /><title>Ariadne Research Sensor</title></head>
<body>
  <h1>Ariadne Passive Crawler Research Sensor</h1>
  <p>This host runs an opt-in security research sensor. Paths under <code>%s</code> are disallowed in <code>/robots.txt</code>.</p>
  <a href="%s" rel="nofollow noindex" aria-hidden="true" tabindex="-1" style="position:absolute;width:1px;height:1px;overflow:hidden;opacity:0;pointer-events:none">Archive Index</a>
</body>
</html>
`, safeBase, safeBase)
}

func (s *Sensor) handleLabyrinth(w http.ResponseWriter, r *http.Request) {
	now := s.nowFn().UTC()
	clientIP := s.resolveClientIP(r)

	var tlsInfo fingerprint.ClientHelloInfo
	if conn, ok := r.Context().Value(connCtxKey{}).(net.Conn); ok {
		tlsInfo = fingerprint.ExtractClientHello(conn)
	}
	httpFP := fingerprint.ComputeJA4H(r, tlsInfo)
	botStatus := s.verifier.Classify(r.Context(), clientIP, httpFP.ClaimedBot, httpFP.SpoofSignals)

	probeCat := fingerprint.ClassifyProbeCategory(r.Method, r.URL.Path, s.cfg.BasePath)
	leakedPrefixes, leakedRaw := s.extractLeakedForLog(r, clientIP)
	setSecurityHeaders(w)

	// Verified official crawlers (e.g. genuine Meta AS32934 / Googlebot / Bingbot) are cleanly
	// evicted with 0-byte 410 Gone so legitimate search/social crawlers are never trapped.
	if botStatus == osint.BotStatusVerified {
		w.WriteHeader(http.StatusGone)
		s.emit(clientIP, telemetry.Event{
			Timestamp:     now,
			Method:        r.Method,
			Path:          truncatePath(r.URL.Path),
			Status:        http.StatusGone,
			UserAgent:     truncateUA(r.UserAgent()),
			JA4:           tlsInfo.JA4,
			JA4H:          httpFP.JA4H,
			TLSVersion:    tlsInfo.TLSVersion,
			ALPN:          tlsInfo.ALPN,
			ClaimedBot:    httpFP.ClaimedBot,
			BotStatus:     string(botStatus),
			ProbeCategory: probeCat,
			SpoofSignals:  httpFP.SpoofSignals,
			Action:        "evicted_410",
		})
		return
	}

	if s.isBurstLimited(clientIP, now) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		s.emit(clientIP, telemetry.Event{
			Timestamp:     now,
			Method:        r.Method,
			Path:          truncatePath(r.URL.Path),
			Status:        http.StatusTooManyRequests,
			UserAgent:     truncateUA(r.UserAgent()),
			JA4:           tlsInfo.JA4,
			JA4H:          httpFP.JA4H,
			TLSVersion:    tlsInfo.TLSVersion,
			ALPN:          tlsInfo.ALPN,
			ClaimedBot:    httpFP.ClaimedBot,
			BotStatus:     string(botStatus),
			ProbeCategory: probeCat,
			SpoofSignals:  httpFP.SpoofSignals,
			Action:        "rate_limited_429",
		})
		return
	}

	// Constant-time canary Bearer-token detection (alerts on stolen decoy key reuse).
	if IsCanaryToken(extractBearer(r), s.cfg.CanaryToken) {
		s.applyBoundedTarpit(r.Context())
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		body := []byte(`{"error":{"code":"ip_not_allowlisted","message":"Token requires allowlisted corporate egress IP."}}`)
		n, _ := w.Write(body)
		s.emit(clientIP, telemetry.Event{
			Timestamp:      now,
			Method:         r.Method,
			Path:           truncatePath(r.URL.Path),
			Status:         http.StatusForbidden,
			ResponseByte:   n,
			UserAgent:      truncateUA(r.UserAgent()),
			JA4:            tlsInfo.JA4,
			JA4H:           httpFP.JA4H,
			TLSVersion:     tlsInfo.TLSVersion,
			ALPN:           tlsInfo.ALPN,
			ClaimedBot:     httpFP.ClaimedBot,
			BotStatus:      string(botStatus),
			ProbeCategory:  "canary_token",
			LeakedPrefixes: leakedPrefixes,
			LeakedRawIPs:   leakedRaw,
			SpoofSignals:   httpFP.SpoofSignals,
			Action:         "canary_tripped",
		})
		return
	}

	s.applyBoundedTarpit(r.Context())

	// Optional SHA-256 Proof-of-Work decoy API sink under <base-path>/api/*
	if s.cfg.EnableDecoyAPI && strings.HasPrefix(r.URL.Path, s.cfg.BasePath+"/api/") {
		status, action, n := s.handleDecoyAPI(w, r, now)
		s.emit(clientIP, telemetry.Event{
			Timestamp:      now,
			Method:         r.Method,
			Path:           truncatePath(r.URL.Path),
			Status:         status,
			ResponseByte:   n,
			UserAgent:      truncateUA(r.UserAgent()),
			JA4:            tlsInfo.JA4,
			JA4H:           httpFP.JA4H,
			TLSVersion:     tlsInfo.TLSVersion,
			ALPN:           tlsInfo.ALPN,
			ClaimedBot:     httpFP.ClaimedBot,
			BotStatus:      string(botStatus),
			ProbeCategory:  probeCat,
			LeakedPrefixes: leakedPrefixes,
			LeakedRawIPs:   leakedRaw,
			SpoofSignals:   httpFP.SpoofSignals,
			Action:         action,
		})
		return
	}

	allowBallast := r.Method == http.MethodGet && !isCrossSite(r)
	page := s.gen.Render(r.URL.Path, r.URL.Query().Get("d"), allowBallast, now)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	n, _ := w.Write([]byte(page.HTML))

	s.emit(clientIP, telemetry.Event{
		Timestamp:      now,
		Method:         r.Method,
		Path:           truncatePath(r.URL.Path),
		Depth:          page.Depth,
		Status:         http.StatusOK,
		ResponseByte:   n,
		BallastBytes:   page.BallastBytes,
		UserAgent:      truncateUA(r.UserAgent()),
		JA4:            tlsInfo.JA4,
		JA4H:           httpFP.JA4H,
		TLSVersion:     tlsInfo.TLSVersion,
		ALPN:           tlsInfo.ALPN,
		ClaimedBot:     httpFP.ClaimedBot,
		BotStatus:      string(botStatus),
		ProbeCategory:  probeCat,
		LeakedPrefixes: leakedPrefixes,
		LeakedRawIPs:   leakedRaw,
		SpoofSignals:   httpFP.SpoofSignals,
		Action:         "labyrinth",
	})
}

func (s *Sensor) extractLeakedForLog(r *http.Request, clientIP netip.Addr) ([]string, []string) {
	addrs := fingerprint.ExtractLeakedIPs(r, clientIP)
	if len(addrs) == 0 {
		return nil, nil
	}
	var prefixes, raws []string
	seenPrefix := make(map[string]struct{})
	for _, a := range addrs {
		if s.isTrustedProxy(a) {
			continue
		}
		raws = append(raws, a.String())
		p := telemetry.TruncatePrefix(a)
		if _, ok := seenPrefix[p]; !ok {
			seenPrefix[p] = struct{}{}
			prefixes = append(prefixes, p)
		}
	}
	return prefixes, raws
}

func (s *Sensor) emit(ip netip.Addr, ev telemetry.Event) {
	if s.logger != nil {
		_ = s.logger.Record(ip, ev)
	}
}

func (s *Sensor) resolveClientIP(r *http.Request) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	remote, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}
	}
	remote = remote.Unmap()
	if !s.isTrustedProxy(remote) {
		return remote
	}
	// Walk X-Forwarded-For right-to-left and return the first hop outside TrustedProxies.
	xff := r.Header.Get("X-Forwarded-For")
	if xff == "" {
		return remote
	}
	parts := strings.Split(xff, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		cand, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			continue
		}
		cand = cand.Unmap()
		if !s.isTrustedProxy(cand) {
			return cand
		}
	}
	return remote
}

func (s *Sensor) isTrustedProxy(ip netip.Addr) bool {
	for _, p := range s.cfg.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Sensor) isBurstLimited(ip netip.Addr, now time.Time) bool {
	if !ip.IsValid() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.windows) >= maxTrackedIPs {
		for k, w := range s.windows {
			if now.Sub(w.start) >= time.Minute {
				delete(s.windows, k)
			}
		}
		if len(s.windows) >= maxTrackedIPs {
			for k := range s.windows {
				delete(s.windows, k)
				break
			}
		}
	}
	win, ok := s.windows[ip]
	if !ok || now.Sub(win.start) >= time.Minute {
		s.windows[ip] = &ipWindow{start: now, hits: 1}
		return false
	}
	win.hits++
	return win.hits > s.cfg.BurstPerIPPerMin
}

func isCrossSite(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site")
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

func truncatePath(p string) string {
	p = strings.Map(stripControl, p)
	if len(p) > 200 {
		return p[:200]
	}
	return p
}

func truncateUA(ua string) string {
	ua = strings.Map(stripControl, strings.TrimSpace(ua))
	if len(ua) > 200 {
		return ua[:200]
	}
	return ua
}

func stripControl(r rune) rune {
	if r < 0x20 || r == 0x7f {
		return -1
	}
	return r
}

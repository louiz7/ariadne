package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/louiz7/ariadne/internal/labyrinth"
	"github.com/louiz7/ariadne/internal/osint"
	"github.com/louiz7/ariadne/internal/server"
	"github.com/louiz7/ariadne/internal/telemetry"
	"github.com/louiz7/ariadne/internal/ui"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		if err := runServe(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ariadne serve: %v\n", err)
			os.Exit(1)
		}
	case "analyze":
		if err := runAnalyze(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ariadne analyze: %v\n", err)
			os.Exit(1)
		}
	case "trace":
		if err := runTrace(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ariadne trace: %v\n", err)
			os.Exit(1)
		}
	case "ui":
		if err := runUI(os.Args[2:]); err != nil {
			fmt.Fprintf(os.Stderr, "ariadne ui: %v\n", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `ariadne — passive crawler labyrinth, JA4/JA4H fingerprinter & proxy-pool OSINT analyzer

Usage:
  ariadne serve   [flags]   Start the passive HTTP/HTTPS sensor
  ariadne analyze [flags]   Analyze a JSONL telemetry capture (pool size, UA overlaps, ASN, cost)
  ariadne trace   [flags]   Run multi-stage passive attribution on public IPs (BGP/RDAP/RIPEstat/InternetDB/DNS/CT)
  ariadne ui      [flags]   Start the local web UI to launch and monitor passive trace runs`)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	addr := fs.String("listen", "127.0.0.1:8443", "Listen address (host:port)")
	certFile := fs.String("tls-cert", "", "TLS certificate PEM (enables native JA4 ClientHello capture)")
	keyFile := fs.String("tls-key", "", "TLS private key PEM")
	basePath := fs.String("base-path", "/archive", "Labyrinth URL base path (disallowed in /robots.txt)")
	logPath := fs.String("log", "ariadne-telemetry.jsonl", "JSONL telemetry output path (empty disables file logging)")
	logMaxMB := fs.Int64("log-max-mb", 100, "Maximum telemetry file size in MiB before fail-closed stop")
	storeRawIP := fs.Bool("store-raw-ip", false, "Store raw client IPs in JSONL (false by default: HMAC hash + /24 prefix only)")
	trustedProxies := fs.String("trusted-proxies", "", "Comma-separated CIDR list trusted for X-Forwarded-For (empty = ignore XFF)")
	branchFactor := fs.Int("branch-factor", labyrinth.DefaultBranchFactor, "Deterministic child links per page (4..40)")
	ballast := fs.Bool("ballast", false, "Opt-in depth-tiered incompressible Base64 ballast (128 KiB -> 512 KiB -> 1 MiB)")
	minuteCapMB := fs.Int64("ballast-minute-cap-mb", 60, "Global ballast cap in MiB per minute")
	dailyCapGB := fs.Int64("ballast-daily-cap-gb", 50, "Global ballast cap in GiB per 24h")
	burstPerMin := fs.Int("burst-per-ip", 60, "Per-IP request cap per minute before 0-byte 429")
	enableFCrDNS := fs.Bool("fcrdns", false, "Enable Forward-Confirmed Reverse DNS for verified-bot checks")
	enableTarpit := fs.Bool("tarpit", false, "Enable concurrency-capped micro-tarpit (150-650ms, max 10 concurrent)")
	enableDecoyAPI := fs.Bool("decoy-api", false, "Enable SHA-256 Proof-of-Work decoy API sink under <base-path>/api/*")
	powDifficulty := fs.Int("pow-difficulty", 4, "SHA-256 leading hex zeros for decoy PoW challenge (1..5)")
	canaryToken := fs.String("canary-token", "", "Optional >=16-char canary Bearer token (or ARIADNE_CANARY_TOKEN env)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var prefixes []netip.Prefix
	for _, item := range strings.Split(*trustedProxies, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		p, err := netip.ParsePrefix(item)
		if err != nil {
			return fmt.Errorf("invalid --trusted-proxies CIDR %q: %w", item, err)
		}
		prefixes = append(prefixes, p)
	}

	var salt []byte
	if envSalt := strings.TrimSpace(os.Getenv("ARIADNE_IP_HASH_SALT")); envSalt != "" {
		salt = []byte(envSalt)
	}
	logger, err := telemetry.NewLogger(*logPath, salt, *storeRawIP, *logMaxMB*1024*1024)
	if err != nil {
		return err
	}
	defer logger.Close()

	canary := strings.TrimSpace(*canaryToken)
	if canary == "" {
		canary = strings.TrimSpace(os.Getenv("ARIADNE_CANARY_TOKEN"))
	}

	s := server.New(server.Config{
		ListenAddr:       *addr,
		TLSCertFile:      *certFile,
		TLSKeyFile:       *keyFile,
		BasePath:         *basePath,
		TrustedProxies:   prefixes,
		BurstPerIPPerMin: *burstPerMin,
		EnableFCrDNS:     *enableFCrDNS,
		EnableTarpit:     *enableTarpit,
		EnableDecoyAPI:   *enableDecoyAPI,
		PoWDifficulty:    *powDifficulty,
		CanaryToken:      canary,
		Labyrinth: labyrinth.Config{
			BasePath:       *basePath,
			BranchFactor:   *branchFactor,
			BallastEnabled: *ballast,
			MinuteCapBytes: *minuteCapMB * 1024 * 1024,
			DailyCapBytes:  *dailyCapGB * 1024 * 1024 * 1024,
		},
	}, logger)

	mode := "HTTP (no TLS JA4)"
	if *certFile != "" && *keyFile != "" {
		mode = "HTTPS + native JA4 ClientHello capture"
	}
	fmt.Fprintf(os.Stderr, "ariadne listening on %s [%s] base=%s ballast=%v log=%s\n",
		*addr, mode, *basePath, *ballast, *logPath)
	return s.ListenAndServe()
}

func runAnalyze(args []string) error {
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	inPath := fs.String("input", "", "Path to JSONL telemetry file (defaults to stdin)")
	enrichASN := fs.Bool("enrich-asn", false, "Passively enrich top /24 prefixes via Team Cymru BGP DNS")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	r := os.Stdin
	if *inPath != "" && *inPath != "-" {
		f, err := os.Open(*inPath)
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}

	rep, err := osint.AnalyzeJSONL(context.Background(), r, *enrichASN)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	fmt.Printf("=== Ariadne Passive OSINT & Proxy-Pool Report ===\n")
	fmt.Printf("Total requests:      %d\n", rep.TotalRequests)
	fmt.Printf("Unique IP hashes:    %d (%.1f%% unique)\n", rep.UniqueIPHashes, rep.UniquenessRatio*100)
	fmt.Printf("Unique /24 prefixes: %d\n", rep.UniquePrefixes)
	fmt.Printf("Unique JA4 / UAs:    %d JA4 | %d User-Agents\n", rep.UniqueJA4, rep.UniqueUserAgents)
	if rep.EstimatedPoolSize > 0 {
		fmt.Printf("Est. proxy pool:     ~%d exit IPs (%s)\n", rep.EstimatedPoolSize, rep.PoolSizeNote)
	} else {
		fmt.Printf("Est. proxy pool:     unbounded (%s)\n", rep.PoolSizeNote)
	}
	fmt.Printf("Wire traffic est.:   %.3f GB (origin %.2f MiB, ballast %.2f MiB)\n",
		rep.EstimatedProxyGB,
		float64(rep.ResponseBytes)/(1024*1024),
		float64(rep.BallastBytes)/(1024*1024),
	)

	if len(rep.BotStatusCounts) > 0 {
		fmt.Printf("\nBot Verification:\n")
		for k, v := range rep.BotStatusCounts {
			fmt.Printf("  %-18s %d\n", k, v)
		}
	}
	if len(rep.ProbeCategoryCounts) > 0 {
		fmt.Printf("\nProbe Categories:\n")
		for k, v := range rep.ProbeCategoryCounts {
			fmt.Printf("  %-22s %d\n", k, v)
		}
	}
	if len(rep.SpoofSignalCounts) > 0 {
		fmt.Printf("\nSpoof & Anomaly Signals:\n")
		for k, v := range rep.SpoofSignalCounts {
			fmt.Printf("  %-32s %d\n", k, v)
		}
	}
	if len(rep.UAOverlaps) > 0 {
		fmt.Printf("\nCross-UA IP Overlaps (shared exit nodes across distinct UA families):\n")
		for _, ov := range rep.UAOverlaps {
			fmt.Printf("  %s <-> %s : %d shared IPs (%d vs %d)\n",
				ov.FamilyA, ov.FamilyB, ov.SharedIPs, ov.FamilyAIPs, ov.FamilyBIPs)
		}
	}
	if len(rep.UACarouselIPs) > 0 {
		fmt.Printf("\nSingle-IP UA Carousels (single exit IP rotating >=3 User-Agents):\n")
		for _, c := range rep.UACarouselIPs {
			fmt.Printf("  %s (%s) : %d distinct UAs across %d hits\n",
				c.IPHash, c.IPPrefix, c.DistinctUAs, c.Hits)
		}
	}
	if len(rep.NetworkClassCounts) > 0 {
		fmt.Printf("\nNetwork Classes (passive Team Cymru BGP DNS):\n")
		for k, v := range rep.NetworkClassCounts {
			fmt.Printf("  %-18s %d hits\n", k, v)
		}
	}
	fmt.Printf("\nEstimated Proxy Spend:\n")
	for _, c := range rep.EstimatedCosts {
		fmt.Printf("  %-36s %-18s $%.2f – $%.2f\n", c.Model, c.Unit, c.LowUSD, c.HighUSD)
	}
	return nil
}

func runTrace(args []string) error {
	fs := flag.NewFlagSet("trace", flag.ContinueOnError)
	targetIP := fs.String("ip", "", "Single public unicast IPv4/IPv6 address to trace passively")
	targetIPs := fs.String("ips", "", "Comma-separated public IPs to trace and cluster across ASNs")
	ipFile := fs.String("file", "", "Path to newline/comma-separated file of public IPs (optional '<ip> [campaign_sig] [burst_csv]' per line)")
	concurrency := fs.Int("concurrency", 8, "Concurrent passive lookup workers (1..16)")
	skipCT := fs.Bool("skip-ct", false, "Skip crt.sh / CertSpotter Certificate Transparency pivot")
	forceDeep := fs.Bool("force-deep", false, "Override residential/mobile ethics gate (use only for authorized lab targets)")
	saveDir := fs.String("save", "", "Optional runs directory to persist this run for 'ariadne ui'")
	runName := fs.String("name", "", "Optional label when saving run via --save")
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON report")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var rawBuf strings.Builder
	if v := strings.TrimSpace(*targetIP); v != "" {
		rawBuf.WriteString(v + "\n")
	}
	if v := strings.TrimSpace(*targetIPs); v != "" {
		rawBuf.WriteString(v + "\n")
	}
	if strings.TrimSpace(*ipFile) != "" {
		raw, err := os.ReadFile(*ipFile)
		if err != nil {
			return err
		}
		rawBuf.Write(raw)
		rawBuf.WriteByte('\n')
	}
	targets := ui.ParseTargetLines(rawBuf.String())
	if len(targets) == 0 {
		return fmt.Errorf("missing required --ip, --ips, or --file flag")
	}
	workers := *concurrency
	if workers < 1 {
		workers = 1
	}
	if workers > 16 {
		workers = 16
	}

	startTime := time.Now()
	tr := osint.NewTracer()
	baseOpts := osint.TraceOptions{
		SkipCT:    *skipCT,
		ForceDeep: *forceDeep,
	}

	reports := make([]osint.TraceReport, len(targets))
	errs := make([]error, len(targets))
	sem := make(chan struct{}, workers)
	var wg sync.WaitGroup
	for i, tgt := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, t ui.TraceInput) {
			defer wg.Done()
			defer func() { <-sem }()
			opts := baseOpts
			opts.CampaignSig = t.CampaignSig
			opts.BurstBuckets = t.BurstBuckets
			rep, err := tr.Trace(context.Background(), t.IP, opts)
			reports[idx] = rep
			errs[idx] = err
		}(i, tgt)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	clusters := osint.ClusterTraces(reports)

	if strings.TrimSpace(*saveDir) != "" {
		st, err := ui.NewStore(*saveDir)
		if err != nil {
			return err
		}
		label := strings.TrimSpace(*runName)
		if label == "" {
			label = fmt.Sprintf("CLI trace (%d IPs)", len(reports))
		}
		rec := ui.RunRecord{
			ID:         ui.NewRunID(),
			Name:       label,
			Status:     "done",
			CreatedAt:  startTime.UTC().Format(time.RFC3339),
			FinishedAt: time.Now().UTC().Format(time.RFC3339),
			DurationMs: time.Since(startTime).Milliseconds(),
			TotalIPs:   len(reports),
			Completed:  len(reports),
			Reports:    reports,
			Clusters:   clusters,
		}
		if err := st.Save(rec); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "Saved run %s to %s\n", rec.ID, *saveDir)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if len(reports) == 1 {
			return enc.Encode(reports[0])
		}
		return enc.Encode(struct {
			Reports  []osint.TraceReport  `json:"reports"`
			Clusters []osint.InfraCluster `json:"clusters,omitempty"`
		}{Reports: reports, Clusters: clusters})
	}

	for i, rep := range reports {
		if i > 0 {
			fmt.Println()
		}
		fmt.Printf("=== Ariadne Passive Base-Attribution Trace ===\n")
		fmt.Printf("Target IP:      %s\n", rep.TargetIP)
		if rep.CampaignSig != "" {
			fmt.Printf("Campaign Sig:   %s\n", rep.CampaignSig)
		}
		fmt.Printf("Attribution:    %s (confidence: %s)\n", rep.Role, rep.Confidence)
		fmt.Printf("BGP / ASN:      %s | %s | class=%s | org=%s\n", rep.BGP.ASN, rep.BGP.Country, rep.BGP.NetworkClass, rep.BGP.OrgName)
		if rep.RIPEPrefix != "" || rep.RIPEAbuseEmail != "" {
			fmt.Printf("RIPEstat:       prefix=%s | abuse=%s\n", rep.RIPEPrefix, rep.RIPEAbuseEmail)
		}
		if rep.RDAP != nil {
			fmt.Printf("RDAP:           name=%s | country=%s | org=%s | registered=%s\n",
				rep.RDAP.Name, rep.RDAP.Country, rep.RDAP.OrgName, rep.RDAP.RegisteredAt)
			if len(rep.RDAP.AbuseEmails) > 0 {
				fmt.Printf("RDAP Emails:    %s\n", strings.Join(rep.RDAP.AbuseEmails, ", "))
			}
		}
		if len(rep.Anomalies) > 0 {
			fmt.Printf("Anomalies:      %s\n", strings.Join(rep.Anomalies, ", "))
		}
		if rep.DeepPivotSkipped != "" {
			fmt.Printf("Ethics Gate:    deep host pivot skipped (%s)\n", rep.DeepPivotSkipped)
		}
		if len(rep.ReverseDNS) > 0 {
			fmt.Printf("Reverse DNS:    %s\n", strings.Join(rep.ReverseDNS, ", "))
		}
		if rep.InternetDB != nil {
			fmt.Printf("InternetDB:     ports=%v | tags=%v | hostnames=%v | vulns=%d\n",
				rep.InternetDB.Ports, rep.InternetDB.Tags, rep.InternetDB.Hostnames, rep.InternetDB.VulnCount)
		}
		if rep.ASNFootprint != nil {
			fmt.Printf("ASN Footprint:  %d announced prefix(es), %d downstream(s)\n",
				rep.ASNFootprint.AnnouncedPrefixCount, rep.ASNFootprint.DownstreamCount)
			if len(rep.ASNFootprint.SamplePrefixes) > 0 {
				fmt.Printf("  Prefixes:     %s\n", strings.Join(rep.ASNFootprint.SamplePrefixes, ", "))
			}
			if len(rep.ASNFootprint.Upstreams) > 0 {
				fmt.Printf("  Upstreams:\n")
				for _, u := range rep.ASNFootprint.Upstreams {
					fmt.Printf("    - %s (power=%d) %s\n", u.ASN, u.Power, u.OrgName)
				}
			}
		}
		if rep.PeeringDB != nil {
			fmt.Printf("PeeringDB:      %s | type=%s | policy=%s | %s\n",
				rep.PeeringDB.Name, rep.PeeringDB.InfoType, rep.PeeringDB.PolicyGeneral, rep.PeeringDB.Website)
		}
		if len(rep.CorporateEntities) > 0 {
			fmt.Printf("Corporate Registry Matches:\n")
			for _, ce := range rep.CorporateEntities {
				fmt.Printf("  - [%s] %s | jur=%s | status=%s | reg=%s | %s\n",
					ce.Source, ce.LegalName, ce.Jurisdiction, ce.Status, ce.RegistrationID, ce.PublicRecordURL)
				if len(ce.Officers) > 0 {
					fmt.Printf("      Officers: %s\n", strings.Join(ce.Officers, "; "))
				}
				if len(ce.PSCs) > 0 {
					fmt.Printf("      PSCs:     %s\n", strings.Join(ce.PSCs, "; "))
				}
			}
		}
		if len(rep.RegistryHints) > 0 {
			fmt.Printf("Public Registry Lookups:\n")
			for _, h := range rep.RegistryHints {
				fmt.Printf("  - %s\n", h)
			}
		}
		if len(rep.HostnameChecks) > 0 {
			fmt.Printf("DNS Verification:\n")
			for _, hc := range rep.HostnameChecks {
				status := "STALE/IP-REUSE"
				if hc.LiveMatch {
					status = "LIVE"
				}
				fmt.Printf("  - [%s] %s -> %v\n", status, hc.Hostname, hc.ResolvedIPs)
			}
		}
		if len(rep.VerifiedDomains) > 0 {
			fmt.Printf("Verified Domains: %s\n", strings.Join(rep.VerifiedDomains, ", "))
		}
		if len(rep.DomainIntel) > 0 {
			fmt.Printf("Domain Intel (Passive DNS):\n")
			for _, di := range rep.DomainIntel {
				fmt.Printf("  - [%s] %s | mx=%v | ns=%v | dmarc=%v | saas=%v\n",
					di.Source, di.Domain, di.MXHosts, di.Nameservers, di.DMARCEmails, di.Verifications)
			}
		}
		if len(rep.OperatorDomains) > 0 {
			fmt.Printf("Operator Domains: %s\n", strings.Join(rep.OperatorDomains, ", "))
		}
		if len(rep.CTSubdomains) > 0 {
			fmt.Printf("CT Subdomains (%d):\n", len(rep.CTSubdomains))
			for _, sub := range rep.CTSubdomains {
				fmt.Printf("  - %s\n", sub)
			}
		}
		fmt.Printf("Sources:        %s\n", strings.Join(rep.SourcesQueried, ", "))
	}

	if len(clusters) > 0 {
		fmt.Printf("\n=== Cross-IP Infrastructure Clusters ===\n")
		for _, c := range clusters {
			tag := ""
			if c.CrossASN {
				tag = " [CROSS-ASN]"
			}
			fmt.Printf("  [%s] %s%s -> IPs=%v ASNs=%v\n", c.AnchorType, c.Anchor, tag, c.IPs, c.ASNs)
		}
	}
	return nil
}

func runUI(args []string) error {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	addr := fs.String("listen", "127.0.0.1:8787", "Loopback listen address (host:port)")
	dir := fs.String("dir", "./ariadne-runs", "Directory for saved trace run JSON files")
	allowRemote := fs.Bool("allow-remote", false, "Allow binding to a non-loopback address (put behind auth/reverse proxy)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*allowRemote && !ui.IsLoopbackListen(*addr) {
		return fmt.Errorf("refusing non-loopback --listen %q without --allow-remote (default is 127.0.0.1:8787)", *addr)
	}
	store, err := ui.NewStore(*dir)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              *addr,
		Handler:           ui.NewServer(store, osint.NewTracer()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	fmt.Printf("Ariadne UI listening on http://%s (runs dir: %s)\n", *addr, *dir)
	return srv.ListenAndServe()
}

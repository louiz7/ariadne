# Ariadne

**Stateless crawler research labyrinth with native JA4/JA4H fingerprinting, verified-bot separation, and passive proxy-pool OSINT attribution — written in zero-dependency Go.**

> Named after Ariadne's thread, which traces paths through the Labyrinth.

## Why Ariadne?

Most open-source crawler tarpits stop at generating synthetic text. In practice, modern automated scrapers rotate through massive residential P2P proxy pools and routinely spoof legitimate crawler User-Agents (for example, wrapping `(compatible; meta-externalagent/1.1)` inside desktop Chrome/Firefox/Edge headers) to bypass WAF rules.

Ariadne combines a zero-storage deterministic HTML labyrinth with **passive network attribution** so researchers can measure:

1. **TLS & HTTP Fingerprinting (Native JA4 + JA4H):**
   Wraps Go's `net.Listener` with a bounded, non-blocking `ClientHello` peeker (`internal/fingerprint/ja4.go`) to compute FoxIO-compliant **JA4** TLS fingerprints directly in-process before `crypto/tls` terminates the handshake — zero CGo, zero external reverse proxies.
2. **Verified-Bot vs. Spoofed-Bot Separation (`internal/osint/botverify.go`):**
   Checks bot User-Agent claims against official CIDR ranges (and optional Forward-Confirmed Reverse DNS) plus hybrid-UA heuristics. Verified crawlers receive a clean `0-byte 410 Gone` eviction; spoofed crawlers are tagged (`spoofed_bot`) for analysis.
3. **Proxy-Pool Size & Cross-UA Overlap Attribution (`internal/osint/pool.go`):**
   - Solves the Mark-and-Recapture / Birthday-Paradox equation $U = M(1 - e^{-n/M})$ to estimate rotating exit-pool size $M$ from unique vs. total hits.
   - Computes **cross-User-Agent IP overlap clusters** — surfacing when two seemingly separate crawler identities (e.g., a spoofed bot UA and a rotating Chrome UA) share the exact same underlying proxy exit nodes.
4. **Passive BGP/ASN Classification (`internal/osint/bgp.go`):**
   Optionally enriches truncated `/24` prefixes via passive Team Cymru BGP DNS TXT lookups to classify exit pools (`residential_isp`, `mobile`, `datacenter`) without ever sending a single packet to an exit IP.
5. **Hardened Anti-Amplification Guardrails:**
   Explicit `http.Server` timeouts, `MaxHeaderBytes`, `MaxBytesReader`, explicit `--trusted-proxies` CIDR validation for `X-Forwarded-For`, per-IP burst limits (`429`), cross-site ballast blocking, and opt-in depth-tiered ballast bounded by per-minute and 24-hour global byte budgets.

## Observed Attack Vectors & Attribution Mechanisms

Ariadne's detection and attribution rules are built around real-world automated traffic patterns observed against public HTTPS origins:

| # | Attack Vector / TTP | Observable Signal in Wild Traffic | Passive Attribution in Ariadne | Defensive Response |
|---|---|---|---|---|
| 1 | **Hybrid Bot UA Spoofing** (WAF-bypass impersonation of Meta, OpenAI, Anthropic, Google) | Rotating desktop UAs wrapped with bot tokens, e.g. `Mozilla/5.0 ... Chrome/159 ... (compatible; meta-externalagent/1.1)` ignoring `robots.txt` | `hybrid_browser_bot_ua` + official CIDR/FCrDNS verification (`verified_bot` vs. `spoofed_bot`) + **Cross-UA IP Overlap Graph** proving shared exit nodes with non-bot scraper threads | Evict verified bots cleanly (`410 Gone`), isolate and tag spoofers (`spoofed_bot`) without leaking WAF rules |
| 2 | **Global P2P Residential Proxy Rotation** (with DC fallback) | 100% per-request IP rotation across global consumer FTTH/mobile ISPs (80–90%) mixed with cheap datacenter exit nodes (10–20%) | **Birthday-Paradox Pool-Size Estimator** (`EstimatePoolSize`) + passive Team Cymru `/24` BGP/ASN classification (`residential_isp` / `mobile` / `datacenter`) + JA4 clustering across thousands of IPs | Avoid naive per-IP DB write amplification; use stateless routing + global per-minute/daily byte caps |
| 3 | **AI Agent & MCP Credential Harvesting** | Targeted probes for `/.anthropic/config.json`, `/.config/anthropic/credentials/default.json`, `/.env.openai`, `/.env.anthropic`, `/.env.ollama`, `/.mcp.json`, `/mcp`, `/api/mcp` | Automatic `ai_mcp_probe` + `secret_harvest` taxonomy tagging paired with JA4/JA4H and ASN origin | Return clean `404` with strict security headers; never expose local agent/MCP configs inside web roots |
| 4 | **Single-IP UA Carousel & Stale Scraper Libraries** | One static scanner IP rotating 3–30+ distinct UAs per session, including archaic entries (`Symbian/3; Series60/5.2 NokiaC6-01`, `MSIE 6/7`) from outdated `fake-useragent` lists | **Single-IP UA Carousel Detector** (`ua_carousel_ips` for `>=3` distinct UAs per `ip_hash`) + `stale_scraper_ua_list` signal | Attribute the full multi-UA campaign to a single operator/ASN and enforce per-IP burst limits (`429`) |
| 5 | **Malformed Synthetic Browser UAs on Unsolicited POSTs** | Mass `POST /`, `/login`, `/admin`, `/dashboard` probes sending synthetic Chrome UAs missing `AppleWebKit/537.36` or missing `Sec-Fetch-*` / `Accept-Language` headers over HTTPS | `malformed_browser_ua`, `browser_ua_missing_sec_fetch`, `browser_ua_missing_accept_language` + `unsolicited_post_probe` classification | Bound request bodies (`MaxBytesReader`), enforce origin/CSRF checks, reject unsolicited POSTs cheaply |
| 6 | **Raw-IP Referer Fabrication** | Automated scans sending raw IPv4/IPv6 literals in the `Referer` header (e.g. `http://198.51.100.10/`) when hitting domain virtual hosts | `raw_ip_referer` anomaly flag in `ComputeJA4H` | High-confidence non-human signal; combine with strict `Host` allowlisting at edge |
| 7 | **GraphQL & OpenAPI Schema Reconnaissance** | Systematic permutations (`/graphql`, `/api/graphql`, `/graphql/api`, `/api/gql`, `/openapi.json`, `/swagger.json`, `/server-status`) from `l9scan`/`zgrab`/custom scanners | `api_graphql_recon` taxonomy + JA4/JA4H clustering across scanner campaigns | Keep internal schemas/debug endpoints off public listeners; verify edge `404` posture |
| 8 | **Malformed HTTP & Broken-Regex Scraper Probes** | Empty request lines, raw header fragments (`Accept: */*`), or unescaped HTML snippets accidentally sent as URL paths by regex-based link extractors | Strict `ReadHeaderTimeout`, `MaxHeaderBytes`, `sanitizePath`, and fail-closed `400`/`404` handling | Enforce tight header/read timeouts at both reverse proxy and Go `http.Server` |

## Quickstart

Requires Go 1.24+ (zero third-party dependencies).

```bash
# Run all unit & end-to-end tests (with race detector)
go test -race ./...

# Build single static binary
go build -o ariadne ./cmd/ariadne
```

### Start the passive research sensor

```bash
# Compact passive research mode (HTTP behind reverse proxy, ballast off by default)
ARIADNE_IP_HASH_SALT="$(openssl rand -hex 32)" \
./ariadne serve \
  --listen 127.0.0.1:8080 \
  --trusted-proxies 127.0.0.0/8 \
  --log capture.jsonl

# Native HTTPS mode with direct JA4 TLS ClientHello capture
ARIADNE_IP_HASH_SALT="$(openssl rand -hex 32)" \
./ariadne serve \
  --listen :443 \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/privkey.pem \
  --log capture.jsonl
```

### Analyze a telemetry capture

```bash
# Offline pool-size, UA-overlap, JA4, and proxy cost report
./ariadne analyze --input capture.jsonl

# Include passive Team Cymru BGP/ASN & network-class breakdown (queries /24 prefixes only)
./ariadne analyze --input capture.jsonl --enrich-asn

# Machine-readable JSON output
./ariadne analyze --input capture.jsonl --enrich-asn --json
```

### Trace a raw server / datacenter / leaked-header IP passively ("to the base")

```bash
# Multi-stage passive pivot: Team Cymru BGP -> RIPEstat -> RDAP -> Shodan InternetDB -> rDNS -> crt.sh CT
# (100% passive, zero API keys required, zero packets sent to target IP)
./ariadne trace --ip 198.51.100.10

# Machine-readable JSON output
./ariadne trace --ip 198.51.100.10 --json
```

**Built-in Ethics Gate:** `ariadne trace` automatically halts deep host pivoting (`InternetDB` / `crt.sh`) when Stage 1 classifies an IP as a consumer `residential_isp` or `mobile` exit, focusing deep infrastructure pivoting strictly on datacenter hosts, proxy gateways, scanners, and leaked server IPs.

## Passive Base-Attribution Pipeline (`ariadne trace`)

```text
Incoming Request / Raw Server IP / Leaked Header IP
   │
   ├─► Stage 1: Network & Ownership Coherency
   │     • Team Cymru BGP DNS (announcing ASN, country)
   │     • RIPEstat (prefix, authoritative abuse contact)
   │     • RDAP (registry org, netname, registration date)
   │     └─► Flags geo_drift & leased_subnet_candidate mismatches
   │
   ├─► Ethics Gate
   │     • residential_isp / mobile ──► STOP (aggregate by ASN/pool only)
   │     • datacenter / proxy / leaked server ──► continue to Stage 2
   │
   └─► Stage 2: Passive Infrastructure Pivoting (0 packets to target IP)
         • Shodan InternetDB (pre-indexed ports, hostnames, proxy/vpn tags, CPEs)
         • Passive rDNS + generic cloud/ISP zone filtering
         • crt.sh Certificate Transparency pivot on operator domains (SANs & sister hosts)
         └─► Role classification: proxy_gateway_candidate | operator_infra_candidate | datacenter_host
```

## Architecture

```text
cmd/ariadne/main.go               CLI entrypoints (`serve`, `analyze`, and `trace`)
internal/fingerprint/ja4.go       Raw TLS ClientHello parser (JA4) + non-blocking JA4Listener
internal/fingerprint/ja4h.go      HTTP header-order fingerprint (JA4H), spoof signals & leaked-IP extraction
internal/labyrinth/generator.go   Stateless SHA-256 HTML maze + opt-in rate-capped ballast
internal/osint/botverify.go       Verified crawler CIDRs + optional FCrDNS verifier
internal/osint/bgp.go             Passive Team Cymru DNS ASN resolver + org classifier
internal/osint/pool.go            Birthday-paradox pool estimator, UA overlaps, UA carousels, cost matrix
internal/osint/trace.go           Multi-stage passive base-attribution tracer (RDAP/RIPEstat/InternetDB/crt.sh)
internal/telemetry/logger.go      Privacy-preserving JSONL writer (HMAC hash + /24 /48 prefix + leaked prefixes)
internal/server/server.go         Hardened net/http sensor with explicit proxy trust & caps
```

## Ethics & Privacy

See [ETHICS.md](./ETHICS.md). Ariadne is strictly passive, stores no raw IPs by default, respects `/robots.txt`, and evicts verified search/social crawlers cleanly.

## License

MIT — see [LICENSE](./LICENSE).

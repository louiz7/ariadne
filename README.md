# Ariadne

**Stateless crawler research labyrinth with native JA4/JA4H fingerprinting, verified-bot separation, and passive proxy-pool OSINT attribution — written in zero-dependency Go.**

> Named after Ariadne's thread, which traces paths through the Labyrinth.

- [Part 1: For Non-Techies (Plain English)](#part-1-for-non-techies-plain-english)
- [Part 2: For Techies (Technical Specifications & Internals)](#part-2-for-techies-technical-specifications--internals)

---

## Part 1: For Non-Techies (Plain English)

When bots, scrapers, or exploit scanners hit a website, they rarely show their real face. Instead, they hide behind thousands of rotating proxy IP addresses (often borrowed from everyday home routers or mobile phones) and pretend to be normal web browsers or well-known crawlers like Google or Meta. Looking at a single IP address almost never tells you who is actually behind the traffic.

**Ariadne is a small, self-contained security research tool with three jobs:**

1. **`ariadne serve` — Observe & Fingerprint Bots Safely (The Sensor)**
   - Hosts an invisible, synthetic HTML "maze" on a path that `/robots.txt` explicitly tells crawlers not to visit. Real people never see it, and legitimate search/social bots (Google, Bing, Meta, OpenAI, Anthropic, Apple) are politely turned away immediately.
   - Aggressive bots that ignore the rules keep clicking through generated pages that take **zero disk space and zero database storage**.
   - While they crawl — or hunt for leaked password/API files — Ariadne silently records *how* their software connects (technical handshake patterns, header order, fake browser names, and any real server addresses accidentally leaked in proxy headers).
   - **Privacy first:** Raw visitor IP addresses are not saved by default; only anonymized hashes and rough network ranges are stored.

2. **`ariadne analyze` — Unmask Proxy Pools & Estimate Costs (The Analyzer)**
   - Reads the recorded log and answers practical questions: *How big is this bot's proxy pool? Are they using home/mobile connections or cheap data-center servers? Roughly how much money is this crawl costing them?*
   - Spots when two seemingly unrelated bots (for example, a fake "Meta crawler" and a rotating Windows Chrome scraper) share the exact same proxy addresses — proving both are run by the same operator.
   - Flags single servers pretending to be dozens of different browsers in a row (including outdated lists that still pretend to be 2010 Nokia phones).

3. **`ariadne trace` — Trace Raw Server IPs Back Toward the Operator (The Passive Tracer)**
   - Give it a server IP (such as a data-center scanner or an IP leaked inside a proxy header) and Ariadne automatically looks up **public, passive internet records** (routing registries, ownership records, pre-indexed open ports, and public SSL certificate logs) — **without ever sending a single packet back to the target**.
   - Highlights proxy gateways, misconfigured subnets, and related domains belonging to the same infrastructure.
   - **Built-in ethics stop:** If an IP belongs to a normal home internet or mobile carrier, deep lookups stop automatically so private households are never profiled.

---

## Part 2: For Techies (Technical Specifications & Internals)

### 1. Runtime & HTTP Server Hardening

| Component | Specification |
|---|---|
| **Language & Dependencies** | Go 1.24+, **zero third-party modules** (100% standard library, single static binary) |
| **HTTP Timeouts** | `ReadHeaderTimeout: 5s`, `ReadTimeout: 10s`, `WriteTimeout: 15s`, `IdleTimeout: 60s` |
| **Request Bounds** | `MaxHeaderBytes: 16 KiB`, `http.MaxBytesReader: 4 KiB`, isolated `http.NewServeMux()` (no `pprof`/default mux) |
| **Proxy Trust (`GO-HTTP-003`)** | Explicit `--trusted-proxies` CIDR list; walks `X-Forwarded-For` right-to-left only when `RemoteAddr` is trusted (otherwise ignores `XFF` for identity) |
| **Security Headers** | `CSP: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store` |
| **Per-IP Burst Limiter** | Bounded in-memory tracker (max `4,096` IPs), default `60 req/min/IP` → `0-byte 429 Too Many Requests` (`Retry-After: 60`) |

### 2. Native TLS (`JA4`) & HTTP (`JA4H`) Fingerprinting

- **Non-Blocking Raw `ClientHello` Peeking (`internal/fingerprint/ja4.go`):**
  `JA4Listener` wraps `net.Listener` with a lazy `PeekConn` (`sync.Once` + `sync.RWMutex`) that reads at most one TLS handshake record (`<= 16,389 B`, `3 s` read deadline), computes a **FoxIO-spec JA4 fingerprint** (`<a:10>_<b:12>_<c:12>` with GREASE filtering, `supported_versions` negotiation, SNI/ALPN extraction, sorted cipher/extension hashes, and original-order `signature_algorithms`), and replays the exact unread bytes transparently to `crypto/tls.Server`. Metadata is attached via `http.Server.ConnContext`.
- **HTTP Fingerprinting & Consistency Checks (`internal/fingerprint/ja4h.go`):**
  Computes `JA4H` (method, HTTP version, cookie/referer flags, header count, normalized `Accept-Language`, sorted header-name SHA-256) and emits structured spoof/anomaly signals:
  - `hybrid_browser_bot_ua` (e.g. `Mozilla/5.0 ... Chrome/159 ... (compatible; meta-externalagent/1.1)`)
  - `malformed_browser_ua` (`Chrome/` without `AppleWebKit/`, `Firefox/` without `Gecko/`)
  - `stale_scraper_ua_list` (`Symbian/`, `Series60/`, `MSIE 6/7`, `Windows NT 5.`)
  - `raw_ip_referer` (`Referer` host is a raw IPv4/IPv6 literal)
  - `browser_ua_missing_sec_fetch`, `browser_ua_missing_accept_language`, `browser_ua_legacy_tls`
- **Passive Leaked-IP Extraction (`ExtractLeakedIPs`):**
  Passively extracts global unicast IPs appearing in untrusted `X-Forwarded-For`, RFC 7239 `Forwarded`, `X-Real-IP`, `True-Client-IP`, `Client-IP`, `X-ProxyUser-Ip`, and `Referer` headers (filtering private/loopback/self/trusted-proxy addresses) as OSINT pivot candidates without ever trusting them for access control.

### 3. Stateless Labyrinth & Anti-Amplification Engine

- **Deterministic Generation (`internal/labyrinth/generator.go`):**
  Zero disk/DB state. Each node is derived purely from `SHA-256("ariadne-node:" + sanitizedPath + ":d" + depth)` with configurable branching factor (`4..40`, default `24`; max depth clamped at `99,999`). All dynamic output is `html.EscapeString`-escaped; zero `<script>` tags.
- **Link Ordering & Opt-In Ballast:**
  All child links are emitted **above** the envelope block. Heavy ballast is **off by default** (`--ballast=false`). When explicitly enabled for controlled bandwidth experiments, a single lazy-initialized `~1 MiB` `crypto/rand` Base64 buffer in RAM is sliced per node (`O(1)`, ~0 ms CPU, resists gzip/brotli shrinking to >75% wire size):
  - Depth tiers: `d <= 1 → 0 B`, `d = 2 → 128 KiB`, `d = 3 → 512 KiB`, `d >= 4 → 1 MiB`
  - Hard global guardrails: `--ballast-minute-cap-mb` (default `60 MiB/min` ≈ `1 MiB/s`) **and** `--ballast-daily-cap-gb` (default `50 GiB/24h`), gracefully degrading to compact `~10 KiB` HTML when exhausted.
  - Never served to non-`GET` methods or `Sec-Fetch-Site: cross-site` requests.

### 4. Telemetry Schema & Privacy Defaults

- Append-only JSONL (`0600` file mode, fail-closed `--log-max-mb` default `100 MiB`).
- Raw client IPs and raw leaked IPs are **omitted by default** (`--store-raw-ip=false`).
- Each event stores a keyed 16-hex HMAC-SHA256 `ip_hash` (`ARIADNE_IP_HASH_SALT`, or random per-process 32-byte salt), truncated network prefix (`ip_prefix`: IPv4 `/24`, IPv6 `/48`), `ja4`, `ja4h`, `bot_status`, `probe_category`, `spoof_signals`, `leaked_prefixes`, `response_bytes`, and `ballast_bytes`.

### 5. Attribution Math, Verified-Bot Filtering & Passive Trace Pipeline

- **Verified-Bot Eviction (`internal/osint/botverify.go`):**
  Matches bot claims against built-in official CIDR prefixes (Meta `AS32934`, Googlebot, Bingbot, Applebot, OpenAI `GPTBot`/`OAI-SearchBot`, Anthropic `ClaudeBot`, PerplexityBot) plus optional Forward-Confirmed Reverse DNS (`--fcrdns`). Verified crawlers receive `0-byte 410 Gone`.
- **Pool-Size & Cluster Attribution (`internal/osint/pool.go`):**
  - Solves $U = M(1 - e^{-n/M})$ via 80-step bisection (`EstimatePoolSize`) to estimate exit-pool size $M$ from total draws $n$ and unique hashes $U$.
  - Builds pairwise **Cross-UA IP Overlap Clusters** (`ua_overlaps`) across coarse UA families and flags **Single-IP UA Carousels** (`ua_carousel_ips` for `>=3` distinct UAs per `ip_hash`).
  - Estimates wire volume (origin response bytes + `8.7 KiB/req` TCP/TLS/header baseline + `12%` proxy tunnel overhead) across 5 proxy/API pricing models.
- **Multi-Stage Passive Tracer (`ariadne trace`, `internal/osint/trace.go`):**
  Zero API keys required; zero packets sent to target IPs; non-global/private/loopback IPs rejected fail-closed; all upstream HTTP responses capped at `512 KiB` and `8 s` timeout.

```text
Public Unicast IP (Datacenter / Scanner / Leaked Header IP)
   │
   ├─► Stage 1: Network & Ownership Coherency
   │     • Team Cymru BGP DNS (announcing ASN, prefix country, ASN org country)
   │     • RIPEstat (prefix, authoritative abuse contact)
   │     • RDAP (registry org, netname, country, abuse emails, registration date)
   │     └─► Flags geo_drift, multi_country_arbitrage (3+ countries),
   │         freemail_abuse_contact (e.g. @gmail.com), & leased_subnet_candidate
   │
   ├─► Ethics Gate
   │     • residential_isp / mobile ──► STOP (aggregate by ASN/pool only)
   │     • datacenter / proxy / leaked server ──► continue to Stage 2
   │
   └─► Stage 2: Passive Infrastructure, Upstream & Corporate Pivoting (0 packets to target IP)
         • Shodan InternetDB (pre-indexed ports, hostnames, proxy/vpn tags, CPEs)
         • RIPEstat ASN Footprint (all announced prefixes + upstream transit providers)
         • PeeringDB (official operator website, network type, peering policy)
         • Public Corporate Registries: GLEIF LEI (free, no key) + optional UK Companies House
           (via ARIADNE_COMPANIES_HOUSE_API_KEY for public officers/directors & PSCs)
         • Passive rDNS + generic cloud/ISP zone filtering + crt.sh Certificate Transparency pivot
         • Multi-IP ClusterTraces (--ips): links distinct ASNs via shared abuse email or RDAP netname family
         └─► Flags tiny_isolated_asn & classifies: proxy_gateway_candidate | operator_infra_candidate | datacenter_host
```

### 6. Observed Attack Vectors & Attribution Catalog

| # | Attack Vector / TTP | Observable Signal in Wild Traffic | Passive Attribution in Ariadne | Defensive Response |
|---|---|---|---|---|
| 1 | **Hybrid Bot UA Spoofing** (WAF-bypass impersonation of Meta, OpenAI, Anthropic, Google) | Rotating desktop UAs wrapped with bot tokens, e.g. `Mozilla/5.0 ... Chrome/159 ... (compatible; meta-externalagent/1.1)` ignoring `robots.txt` | `hybrid_browser_bot_ua` + official CIDR/FCrDNS verification (`verified_bot` vs. `spoofed_bot`) + **Cross-UA IP Overlap Graph** proving shared exit nodes with non-bot scraper threads | Evict verified bots cleanly (`410 Gone`), isolate and tag spoofers (`spoofed_bot`) without leaking WAF rules |
| 2 | **Global P2P Residential Proxy Rotation** (with DC fallback) | 100% per-request IP rotation across global consumer FTTH/mobile ISPs (80–90%) mixed with cheap datacenter exit nodes (10–20%) | **Birthday-Paradox Pool-Size Estimator** (`EstimatePoolSize`) + passive Team Cymru `/24` BGP/ASN classification (`residential_isp` / `mobile` / `datacenter`) + JA4 clustering across thousands of IPs | Avoid naive per-IP DB write amplification; use stateless routing + global per-minute/daily byte caps |
| 3 | **AI Agent & MCP Credential Harvesting** | Targeted probes for `/.anthropic/config.json`, `/.config/anthropic/credentials/default.json`, `/.env.openai`, `/.env.anthropic`, `/.env.ollama`, `/.mcp.json`, `/mcp`, `/api/mcp` | Automatic `ai_mcp_probe` + `secret_harvest` taxonomy tagging paired with JA4/JA4H and ASN origin | Return clean `404` with strict security headers; never expose local agent/MCP configs inside web roots |
| 4 | **Single-IP UA Carousel & Stale Scraper Libraries** | One static scanner IP rotating 3–30+ distinct UAs per session, including archaic entries (`Symbian/3; Series60/5.2 NokiaC6-01`, `MSIE 6/7`) from outdated `fake-useragent` lists | **Single-IP UA Carousel Detector** (`ua_carousel_ips` for `>=3` distinct UAs per `ip_hash`) + `stale_scraper_ua_list` signal | Attribute the full multi-UA campaign to a single operator/ASN and enforce per-IP burst limits (`429`) |
| 5 | **Malformed Synthetic Browser UAs on Unsolicited POSTs** | Mass `POST /`, `/login`, `/admin`, `/dashboard` probes sending synthetic Chrome UAs missing `AppleWebKit/537.36` or missing `Sec-Fetch-*` / `Accept-Language` headers over HTTPS | `malformed_browser_ua`, `browser_ua_missing_sec_fetch`, `browser_ua_missing_accept_language` + `unsolicited_post_probe` classification | Bound request bodies (`MaxBytesReader`), enforce origin/CSRF checks, reject unsolicited POSTs cheaply |
| 6 | **Raw-IP Referer Fabrication** | Automated scans sending raw IPv4/IPv6 literals in the `Referer` header (e.g. `http://198.51.100.10/`) when hitting domain virtual hosts | `raw_ip_referer` anomaly flag in `ComputeJA4H` + passive `ExtractLeakedIPs` pivot | High-confidence non-human signal; combine with strict `Host` allowlisting at edge |
| 7 | **GraphQL & OpenAPI Schema Reconnaissance** | Systematic permutations (`/graphql`, `/api/graphql`, `/graphql/api`, `/api/gql`, `/openapi.json`, `/swagger.json`, `/server-status`) from `l9scan`/`zgrab`/custom scanners | `api_graphql_recon` taxonomy + JA4/JA4H clustering across scanner campaigns | Keep internal schemas/debug endpoints off public listeners; verify edge `404` posture |
| 8 | **Malformed HTTP & Broken-Regex Scraper Probes** | Empty request lines, raw header fragments (`Accept: */*`), or unescaped HTML snippets accidentally sent as URL paths by regex-based link extractors | Strict `ReadHeaderTimeout`, `MaxHeaderBytes`, `sanitizePath`, and fail-closed `400`/`404` handling | Enforce tight header/read timeouts at both reverse proxy and Go `http.Server` |
| 9 | **Bulletproof / Leased-Subnet Multi-Country Arbitrage** | Scanner or proxy-fallback IPs spanning 3+ countries across BGP prefix, ASN org, and RDAP registry, using freemail (`@gmail.com`) abuse contacts or identical RDAP netname families across separate ASNs | `multi_country_arbitrage`, `freemail_abuse_contact`, and multi-IP **Cross-ASN Clustering** (`ariadne trace --ips`) linking separate ASNs via shared RDAP netname prefixes or abuse contacts | Cluster and block/report at the RDAP maintainer or prefix level instead of chasing individual IPs |

### 7. Quickstart & CLI Reference

```bash
# Test with race detector & build single static binary
go test -race ./...
go build -o ariadne ./cmd/ariadne

# 1) Start sensor behind reverse proxy (HTTP) or directly with native JA4 TLS capture (HTTPS)
ARIADNE_IP_HASH_SALT="$(openssl rand -hex 32)" \
./ariadne serve \
  --listen :443 \
  --tls-cert /path/to/fullchain.pem \
  --tls-key /path/to/privkey.pem \
  --log capture.jsonl

# 2) Analyze recorded telemetry (pool size, UA overlaps, carousels, passive /24 ASN, cost model)
./ariadne analyze --input capture.jsonl --enrich-asn

# 3) Trace a single public IP or batch-cluster multiple IPs across ASNs passively
#    (supports --file with optional '<ip> [campaign_sig] [burst_csv]' and --save for the UI)
./ariadne trace --ip 198.51.100.10
./ariadne trace --file ips.txt --concurrency 8 --save ./ariadne-runs --json

# 4) Launch the local embedded monitoring UI (binds strictly to 127.0.0.1:8787 by default)
./ariadne ui --dir ./ariadne-runs
```

### 8. Repository Architecture

```text
cmd/ariadne/main.go               CLI entrypoints (`serve`, `analyze`, `trace`, and `ui`)
internal/fingerprint/ja4.go       Raw TLS ClientHello parser (JA4) + non-blocking JA4Listener
internal/fingerprint/ja4h.go      HTTP header-order fingerprint (JA4H), spoof signals & leaked-IP extraction
internal/labyrinth/generator.go   Stateless SHA-256 HTML maze + opt-in rate-capped ballast
internal/osint/botverify.go       Verified crawler CIDRs + optional FCrDNS verifier
internal/osint/bgp.go             Passive Team Cymru DNS ASN resolver + org classifier
internal/osint/pool.go            Birthday-paradox pool estimator, UA overlaps, UA carousels, cost matrix
internal/osint/trace.go           Multi-stage passive attribution tracer, forward-DNS IP-reuse guard & clustering
internal/osint/pivots.go          Recursive passive DNS intel (MX/NS/SPF/DMARC), CertSpotter CT fallback & port tuples
internal/osint/corporate.go       ASN upstream/prefix footprint, PeeringDB, GLEIF LEI & UK Companies House pivot
internal/ui/                      Minimal zero-dependency embedded local monitoring dashboard (`//go:embed`)
internal/telemetry/logger.go      Privacy-preserving JSONL writer (HMAC hash + /24 /48 prefix + leaked prefixes)
internal/server/server.go         Hardened net/http sensor with explicit proxy trust & caps
```

---

## Ethics & Privacy

See [ETHICS.md](./ETHICS.md). Ariadne is strictly passive, stores no raw IPs by default, respects `/robots.txt`, evicts verified search/social crawlers cleanly, and enforces a residential/mobile ethics gate on deep lookups.

## License

MIT — see [LICENSE](./LICENSE).

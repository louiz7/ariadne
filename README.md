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

## Architecture

```text
cmd/ariadne/main.go               CLI entrypoints (`serve` and `analyze`)
internal/fingerprint/ja4.go       Raw TLS ClientHello parser (JA4) + non-blocking JA4Listener
internal/fingerprint/ja4h.go      HTTP header-order fingerprint (JA4H) + UA spoofing signals
internal/labyrinth/generator.go   Stateless SHA-256 HTML maze + opt-in rate-capped ballast
internal/osint/botverify.go       Verified crawler CIDRs + optional FCrDNS verifier
internal/osint/bgp.go             Passive Team Cymru DNS ASN resolver + org classifier
internal/osint/pool.go            Birthday-paradox pool estimator, UA overlaps, cost matrix
internal/telemetry/logger.go      Privacy-preserving JSONL writer (HMAC hash + /24 /48 prefix)
internal/server/server.go         Hardened net/http sensor with explicit proxy trust & caps
```

## Ethics & Privacy

See [ETHICS.md](./ETHICS.md). Ariadne is strictly passive, stores no raw IPs by default, respects `/robots.txt`, and evicts verified search/social crawlers cleanly.

## License

MIT — see [LICENSE](./LICENSE).

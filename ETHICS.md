# Responsible Research & Ethics Policy

Ariadne is designed strictly for **defensive security research, passive traffic measurement, and crawler/proxy-pool attribution** on infrastructure you own or have explicit written authorization to operate.

## Core Boundaries

1. **Strictly Passive Observation Only:**
   Ariadne never initiates outbound probes, port scans, banner grabs, or HTTP requests toward visiting client IPs. Residential proxy exit nodes frequently belong to unaware consumer households or mobile devices running third-party SDKs; actively probing those hosts is both unethical and potentially unlawful.
   - Optional ASN enrichment (`--enrich-asn`) queries public BGP DNS records (Team Cymru `origin.asn.cymru.com`) using only truncated `/24` network prefixes.
   - Multi-stage passive attribution (`ariadne trace`) queries only public passive registries and pre-indexed databases (`rdap.org`, RIPEstat, Shodan InternetDB, `crt.sh`) and enforces an automatic **residential/mobile ethics gate** that halts deep host pivoting on consumer ISP/mobile exits by default. Non-global/private/loopback IPs are rejected fail-closed.

2. **Privacy by Design:**
   - Raw IP addresses are **not stored** by default (`--store-raw-ip=false`).
   - Telemetry logs record an HMAC-SHA256 pseudonym (`ip_hash`, keyed with a local secret salt) plus a truncated `/24` (IPv4) or `/48` (IPv6) prefix.
   - Public research datasets or write-ups derived from Ariadne must never publish raw residential IP addresses.

3. **Respect Verified Legitimate Crawlers:**
   - The labyrinth path is explicitly disallowed in `/robots.txt` and carries `X-Robots-Tag: noindex, nofollow`.
   - Verified official crawlers matching published CIDR ranges or Forward-Confirmed Reverse DNS (`verified_bot`) are evicted immediately with a `0-byte 410 Gone` response rather than trapped.

4. **Anti-Amplification & Safe Defaults:**
   - Heavy response ballast is **disabled by default** (`--ballast=false`).
   - When enabled for controlled bandwidth-cost experiments, Ariadne enforces hard per-minute (`--ballast-minute-cap-mb`), daily (`--ballast-daily-cap-gb`), per-IP burst (`--burst-per-ip`), and cross-site (`Sec-Fetch-Site: cross-site`) limits.
   - Compression bombs (e.g., multi-gigabyte gzip/brotli bombs) are intentionally excluded and will not be accepted.

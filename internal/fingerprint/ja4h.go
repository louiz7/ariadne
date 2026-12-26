package fingerprint

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

// HTTPFingerprint captures a compact JA4H-style HTTP request fingerprint and consistency signals.
type HTTPFingerprint struct {
	JA4H          string   `json:"ja4h"`
	HeaderCount   int      `json:"header_count"`
	AcceptLang    string   `json:"accept_lang,omitempty"`
	ClaimedBot    string   `json:"claimed_bot,omitempty"`
	ProbeCategory string   `json:"probe_category,omitempty"`
	SpoofSignals  []string `json:"spoof_signals,omitempty"`
}

var knownBotTokens = []struct {
	token string
	label string
}{
	{"meta-externalagent", "meta-externalagent"},
	{"facebookexternalhit", "facebookexternalhit"},
	{"googlebot", "googlebot"},
	{"bingbot", "bingbot"},
	{"gptbot", "gptbot"},
	{"oai-searchbot", "oai-searchbot"},
	{"claudebot", "claudebot"},
	{"claude-searchbot", "claude-searchbot"},
	{"perplexitybot", "perplexitybot"},
	{"applebot", "applebot"},
	{"bytespider", "bytespider"},
}

// ComputeJA4H computes a deterministic JA4H-inspired HTTP header fingerprint and flags
// observable spoofing/automation anomalies (hybrid browser+bot UAs, malformed Chrome/Firefox
// strings, archaic scraper UA lists, raw-IP referers, missing browser fetch metadata).
func ComputeJA4H(r *http.Request, tlsInfo ClientHelloInfo) HTTPFingerprint {
	method := strings.ToLower(r.Method)
	if len(method) > 2 {
		method = method[:2]
	}
	for len(method) < 2 {
		method += "x"
	}

	proto := fmt.Sprintf("%d%d", r.ProtoMajor, r.ProtoMinor)
	if len(proto) != 2 {
		proto = "11"
	}

	cookieFlag := "n"
	if r.Header.Get("Cookie") != "" {
		cookieFlag = "c"
	}
	refererFlag := "n"
	rawRef := strings.TrimSpace(r.Header.Get("Referer"))
	if rawRef != "" {
		refererFlag = "r"
	}

	var keys []string
	for k := range r.Header {
		lk := strings.ToLower(k)
		if lk == "cookie" || lk == "referer" {
			continue
		}
		keys = append(keys, lk)
	}
	sort.Strings(keys)

	langCode := normalizeLang(r.Header.Get("Accept-Language"))
	partA := fmt.Sprintf("%s%s%s%s%02d%s", method, proto, cookieFlag, refererFlag, clamp99(len(keys)), langCode)
	partB := hash12(strings.Join(keys, ","))

	ua := r.UserAgent()
	uaLower := strings.ToLower(ua)
	claimedBot := ""
	for _, b := range knownBotTokens {
		if strings.Contains(uaLower, b.token) {
			claimedBot = b.label
			break
		}
	}

	var signals []string
	looksLikeDesktopBrowser := strings.Contains(ua, "Mozilla/5.0") &&
		(strings.Contains(ua, "Chrome/") || strings.Contains(ua, "Firefox/") || strings.Contains(ua, "Edg/"))

	// 1. Hybrid browser+bot UA (e.g. "Mozilla/5.0 ... Chrome/159 ... (compatible; meta-externalagent/1.1)")
	// is a common WAF-bypass spoofing signature; official Meta/OpenAI/Anthropic crawlers do not wrap
	// themselves inside rotating Windows/Mac/Linux Chrome/Edge/Firefox tokens.
	if claimedBot != "" && looksLikeDesktopBrowser &&
		(claimedBot == "meta-externalagent" || claimedBot == "facebookexternalhit" ||
			claimedBot == "gptbot" || claimedBot == "claudebot" || claimedBot == "perplexitybot") {
		signals = append(signals, "hybrid_browser_bot_ua")
	}

	// 2. Malformed / synthetic browser UA strings (e.g. Chrome without AppleWebKit or Firefox without Gecko).
	if (strings.Contains(ua, "Chrome/") && !strings.Contains(ua, "AppleWebKit/")) ||
		(strings.Contains(ua, "Firefox/") && !strings.Contains(ua, "Gecko/")) {
		signals = append(signals, "malformed_browser_ua")
	}

	// 3. Archaic / stale UA-list entries frequently emitted by outdated fake-useragent pools.
	if strings.Contains(uaLower, "symbian/") || strings.Contains(uaLower, "series60/") ||
		strings.Contains(uaLower, "msie 6.") || strings.Contains(uaLower, "msie 7.") ||
		strings.Contains(uaLower, "windows nt 5.") {
		signals = append(signals, "stale_scraper_ua_list")
	}

	// 4. Raw-IP Referer fabrication (e.g. "http://203.0.113.10/").
	if isRawIPReferer(rawRef) {
		signals = append(signals, "raw_ip_referer")
	}

	// 5. Browser-vs-transport consistency checks.
	if looksLikeDesktopBrowser && claimedBot == "" {
		if r.TLS != nil && r.Header.Get("Sec-Fetch-Site") == "" && r.Header.Get("Sec-Fetch-Mode") == "" {
			signals = append(signals, "browser_ua_missing_sec_fetch")
		}
		if r.Header.Get("Accept-Language") == "" {
			signals = append(signals, "browser_ua_missing_accept_language")
		}
		if tlsInfo.TLSVersion == "10" || tlsInfo.TLSVersion == "11" {
			signals = append(signals, "browser_ua_legacy_tls")
		}
	}

	return HTTPFingerprint{
		JA4H:          partA + "_" + partB,
		HeaderCount:   len(keys),
		AcceptLang:    langCode,
		ClaimedBot:    claimedBot,
		ProbeCategory: ClassifyProbeCategory(r.Method, r.URL.Path, ""),
		SpoofSignals:  signals,
	}
}

// ClassifyProbeCategory maps an incoming path/method into coarse defensive research categories.
func ClassifyProbeCategory(method, path, basePath string) string {
	lp := strings.ToLower(path)
	if basePath != "" && (path == basePath || strings.HasPrefix(path, basePath+"/")) {
		return "labyrinth_crawl"
	}
	if strings.Contains(lp, "/mcp") || strings.Contains(lp, "mcp.json") ||
		strings.Contains(lp, ".anthropic") || strings.Contains(lp, ".env.openai") ||
		strings.Contains(lp, ".env.anthropic") || strings.Contains(lp, ".env.ollama") ||
		strings.Contains(lp, "/v1/models") || strings.Contains(lp, "/v1/chat") {
		return "ai_mcp_probe"
	}
	if strings.Contains(lp, ".env") || strings.Contains(lp, ".git/") ||
		strings.Contains(lp, "firebase-config") || strings.Contains(lp, ".docker/config") ||
		strings.Contains(lp, "aws/credentials") || strings.Contains(lp, ".ds_store") ||
		strings.Contains(lp, "config.json") {
		return "secret_harvest"
	}
	if strings.Contains(lp, "graphql") || strings.Contains(lp, "/gql") ||
		strings.Contains(lp, "openapi.json") || strings.Contains(lp, "swagger") ||
		strings.Contains(lp, "server-status") || strings.Contains(lp, "/pprof") {
		return "api_graphql_recon"
	}
	if strings.Contains(lp, "wp-") || strings.Contains(lp, "xmlrpc.php") ||
		strings.Contains(lp, "eval-stdin.php") || strings.Contains(lp, ".php") ||
		strings.Contains(lp, ".action") || strings.Contains(lp, "actuator") ||
		strings.Contains(lp, "../") || strings.Contains(lp, "%2e%2e") {
		return "cms_rce_probe"
	}
	if method == http.MethodPost {
		return "unsolicited_post_probe"
	}
	return "general_probe"
}

func isRawIPReferer(raw string) bool {
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	_, err = netip.ParseAddr(u.Hostname())
	return err == nil
}

// ExtractLeakedIPs passively collects distinct global unicast IPs leaked in proxy/forwarding
// or raw-IP Referer headers (excluding the resolved clientIP and non-global addresses).
// These values are NEVER trusted for access control; they serve solely as passive OSINT pivots.
func ExtractLeakedIPs(r *http.Request, clientIP netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	addCandidate := func(raw string) {
		raw = strings.TrimSpace(strings.Trim(raw, "\"[]"))
		// Strip optional port on IPv4:port
		if strings.Count(raw, ":") == 1 {
			if host, _, ok := strings.Cut(raw, ":"); ok {
				raw = host
			}
		}
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			return
		}
		addr = addr.Unmap()
		if !addr.IsGlobalUnicast() || addr.IsPrivate() || addr == clientIP.Unmap() {
			return
		}
		seen[addr] = struct{}{}
	}

	for _, hdr := range []string{
		"X-Forwarded-For", "X-Real-IP", "True-Client-IP", "Client-IP", "X-ProxyUser-Ip",
	} {
		for _, val := range r.Header.Values(hdr) {
			for _, part := range strings.Split(val, ",") {
				addCandidate(part)
			}
		}
	}
	// RFC 7239 Forwarded: for=203.0.113.4;proto=https
	for _, val := range r.Header.Values("Forwarded") {
		for _, seg := range strings.Split(val, ",") {
			for _, kv := range strings.Split(seg, ";") {
				kv = strings.TrimSpace(kv)
				if strings.HasPrefix(strings.ToLower(kv), "for=") {
					addCandidate(kv[4:])
				}
			}
		}
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Hostname() != "" {
			addCandidate(u.Hostname())
		}
	}

	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

func normalizeLang(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "0000"
	}
	first := strings.SplitN(raw, ",", 2)[0]
	first = strings.SplitN(first, ";", 2)[0]
	var out strings.Builder
	for i := 0; i < len(first) && out.Len() < 4; i++ {
		b := first[i]
		if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') {
			out.WriteByte(b | 0x20)
		}
	}
	for out.Len() < 4 {
		out.WriteByte('0')
	}
	return out.String()
}

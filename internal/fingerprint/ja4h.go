package fingerprint

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// HTTPFingerprint captures a compact JA4H-style HTTP request fingerprint and consistency signals.
type HTTPFingerprint struct {
	JA4H          string   `json:"ja4h"`
	HeaderCount   int      `json:"header_count"`
	AcceptLang    string   `json:"accept_lang,omitempty"`
	ClaimedBot    string   `json:"claimed_bot,omitempty"`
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

// ComputeJA4H computes a deterministic JA4H-inspired HTTP header fingerprint and checks
// for obvious User-Agent spoofing anomalies (e.g. hybrid browser+bot strings or missing browser headers).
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
	if r.Header.Get("Referer") != "" {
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

	// Hybrid browser+bot UA (e.g. "Mozilla/5.0 ... Chrome/159 ... (compatible; meta-externalagent/1.1)")
	// is a classic WAF-bypass spoofing signature; official Meta/OpenAI/Anthropic bots use clean tokens.
	if claimedBot != "" && looksLikeDesktopBrowser &&
		(claimedBot == "meta-externalagent" || claimedBot == "facebookexternalhit" ||
			claimedBot == "gptbot" || claimedBot == "claudebot" || claimedBot == "perplexitybot") {
		signals = append(signals, "hybrid_browser_bot_ua")
	}

	// Modern Chromium/Firefox over HTTPS sends Sec-Fetch-* headers and Accept-Language.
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
		JA4H:         partA + "_" + partB,
		HeaderCount:  len(keys),
		AcceptLang:   langCode,
		ClaimedBot:   claimedBot,
		SpoofSignals: signals,
	}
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

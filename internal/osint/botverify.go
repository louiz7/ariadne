package osint

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"time"
)

// BotStatus classifies a request's bot identity claim against network ownership.
type BotStatus string

const (
	BotStatusUnverified BotStatus = "unverified"
	BotStatusVerified   BotStatus = "verified_bot"
	BotStatusSpoofed    BotStatus = "spoofed_bot"
)

type botRule struct {
	name        string
	prefixes    []netip.Prefix
	rdnsSuffix  []string
}

// BotVerifier separates verified official crawlers from spoofed User-Agent scrapers.
type BotVerifier struct {
	rules       []botRule
	enableFCrDNS bool
	resolver    *net.Resolver
}

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

// NewDefaultBotVerifier initializes built-in well-known crawler CIDR ranges and rDNS suffixes.
// Operators can keep enableFCrDNS=false in hot request paths to avoid DNS latency.
func NewDefaultBotVerifier(enableFCrDNS bool) *BotVerifier {
	return &BotVerifier{
		enableFCrDNS: enableFCrDNS,
		resolver:     net.DefaultResolver,
		rules: []botRule{
			{
				name: "meta-externalagent",
				prefixes: mustPrefixes(
					"57.141.0.0/16",
					"66.220.144.0/20",
					"69.63.176.0/20",
					"69.171.224.0/19",
					"173.252.64.0/18",
					"2a03:2880::/32",
				),
				rdnsSuffix: []string{".fbsv.net.", ".facebook.com."},
			},
			{
				name: "facebookexternalhit",
				prefixes: mustPrefixes(
					"57.141.0.0/16",
					"66.220.144.0/20",
					"69.63.176.0/20",
					"69.171.224.0/19",
					"173.252.64.0/18",
					"2a03:2880::/32",
				),
				rdnsSuffix: []string{".fbsv.net.", ".facebook.com."},
			},
			{
				name:       "googlebot",
				prefixes:   mustPrefixes("66.249.64.0/19", "64.233.160.0/19", "2001:4860:4801::/48"),
				rdnsSuffix: []string{".googlebot.com.", ".google.com."},
			},
			{
				name:       "bingbot",
				prefixes:   mustPrefixes("157.55.39.0/24", "40.77.167.0/24", "207.46.13.0/24", "52.167.144.0/24"),
				rdnsSuffix: []string{".search.msn.com."},
			},
			{
				name:       "applebot",
				prefixes:   mustPrefixes("17.0.0.0/8"),
				rdnsSuffix: []string{".applebot.apple.com."},
			},
			{
				// Published OpenAI crawler ranges (verify periodically against openai.com/gptbot.json).
				name:     "gptbot",
				prefixes: mustPrefixes("74.7.224.0/19", "20.171.206.0/24", "20.171.207.0/24", "52.230.152.0/24"),
			},
			{
				// Published OpenAI SearchBot ranges (verify periodically against openai.com/searchbot.json).
				name:     "oai-searchbot",
				prefixes: mustPrefixes("74.7.175.0/24", "74.7.241.0/24", "51.8.102.0/24"),
			},
			{
				// Published Anthropic ClaudeBot range (AS399358).
				name:     "claudebot",
				prefixes: mustPrefixes("216.73.216.0/21"),
			},
			{
				// Published PerplexityBot range (verify periodically against perplexity.ai/perplexitybot.json).
				name:     "perplexitybot",
				prefixes: mustPrefixes("18.97.9.0/24", "18.97.14.80/28"),
			},
		},
	}
}

// Classify verifies whether claimedBot is backed by an official network prefix (or FCrDNS).
func (v *BotVerifier) Classify(ctx context.Context, ip netip.Addr, claimedBot string, spoofSignals []string) BotStatus {
	if claimedBot == "" {
		return BotStatusUnverified
	}
	for _, sig := range spoofSignals {
		if sig == "hybrid_browser_bot_ua" {
			return BotStatusSpoofed
		}
	}
	ip = ip.Unmap()
	if !ip.IsValid() {
		return BotStatusSpoofed
	}
	var matched *botRule
	for i := range v.rules {
		if v.rules[i].name == claimedBot {
			matched = &v.rules[i]
			break
		}
	}
	if matched == nil {
		return BotStatusUnverified
	}
	for _, p := range matched.prefixes {
		if p.Contains(ip) {
			return BotStatusVerified
		}
	}
	if v.enableFCrDNS && len(matched.rdnsSuffix) > 0 && v.verifyFCrDNS(ctx, ip, matched.rdnsSuffix) {
		return BotStatusVerified
	}
	return BotStatusSpoofed
}

func (v *BotVerifier) verifyFCrDNS(ctx context.Context, ip netip.Addr, suffixes []string) bool {
	cctx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	names, err := v.resolver.LookupAddr(cctx, ip.String())
	if err != nil {
		return false
	}
	for _, host := range names {
		lh := strings.ToLower(host)
		okSuffix := false
		for _, s := range suffixes {
			if strings.HasSuffix(lh, s) {
				okSuffix = true
				break
			}
		}
		if !okSuffix {
			continue
		}
		addrs, err := v.resolver.LookupNetIP(cctx, "ip", host)
		if err != nil {
			continue
		}
		for _, resolved := range addrs {
			if resolved.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

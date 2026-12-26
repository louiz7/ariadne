package osint

import (
	"context"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DomainIntel captures passive DNS intelligence (MX, NS, SPF, DMARC, verification tokens)
// for a live-verified domain or custom non-freemail abuse domain without touching the target host.
type DomainIntel struct {
	Domain        string   `json:"domain"`
	Source        string   `json:"source"` // verified_host | abuse_domain
	MXHosts       []string `json:"mx_hosts,omitempty"`
	Nameservers   []string `json:"nameservers,omitempty"`
	SPF           string   `json:"spf,omitempty"`
	DMARCEmails   []string `json:"dmarc_emails,omitempty"`
	Verifications []string `json:"verifications,omitempty"`
}

func (t *Tracer) fetchDomainIntel(ctx context.Context, domain, source string) *DomainIntel {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if !isSafeDomain(domain) {
		return nil
	}
	t.cacheMu.Lock()
	if cached, ok := t.domainIntelCache[domain]; ok {
		t.cacheMu.Unlock()
		if cached == nil {
			return nil
		}
		cp := *cached
		cp.Source = source
		return &cp
	}
	t.cacheMu.Unlock()

	if t.mxLookup == nil && t.nsLookup == nil && t.txtLookup == nil {
		return nil
	}

	intel := &DomainIntel{Domain: domain, Source: source}

	if t.mxLookup != nil {
		mctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		mxs, err := t.mxLookup(mctx, domain)
		cancel()
		if err == nil {
			seen := make(map[string]struct{})
			for _, h := range mxs {
				clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
				if clean != "" && isSafeDomain(clean) {
					if _, ok := seen[clean]; !ok {
						seen[clean] = struct{}{}
						intel.MXHosts = append(intel.MXHosts, clean)
					}
				}
			}
			sort.Strings(intel.MXHosts)
			if len(intel.MXHosts) > 4 {
				intel.MXHosts = intel.MXHosts[:4]
			}
		}
	}

	if t.nsLookup != nil {
		nctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		nss, err := t.nsLookup(nctx, domain)
		cancel()
		if err == nil {
			seen := make(map[string]struct{})
			for _, h := range nss {
				clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
				if clean != "" && isSafeDomain(clean) {
					if _, ok := seen[clean]; !ok {
						seen[clean] = struct{}{}
						intel.Nameservers = append(intel.Nameservers, clean)
					}
				}
			}
			sort.Strings(intel.Nameservers)
			if len(intel.Nameservers) > 4 {
				intel.Nameservers = intel.Nameservers[:4]
			}
		}
	}

	if t.txtLookup != nil {
		tctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		txts, err := t.txtLookup(tctx, domain)
		cancel()
		if err == nil {
			seenVer := make(map[string]struct{})
			for _, txt := range txts {
				s := strings.TrimSpace(txt)
				ls := strings.ToLower(s)
				if strings.HasPrefix(ls, "v=spf1") && intel.SPF == "" {
					if len(s) > 180 {
						s = s[:180] + "..."
					}
					intel.SPF = s
					continue
				}
				if tag := classifyVerificationTXT(ls); tag != "" {
					if _, ok := seenVer[tag]; !ok {
						seenVer[tag] = struct{}{}
						intel.Verifications = append(intel.Verifications, tag)
					}
				}
			}
			sort.Strings(intel.Verifications)
		}

		// Passive _dmarc.<domain> lookup often exposes operator/admin rua=mailto: addresses.
		dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		dmarcTxts, err := t.txtLookup(dctx, "_dmarc."+domain)
		cancel()
		if err == nil {
			seenEm := make(map[string]struct{})
			for _, txt := range dmarcTxts {
				for _, em := range extractDMARCEmails(txt) {
					if _, ok := seenEm[em]; !ok {
						seenEm[em] = struct{}{}
						intel.DMARCEmails = append(intel.DMARCEmails, em)
					}
				}
			}
			sort.Strings(intel.DMARCEmails)
		}
	}

	hasAny := len(intel.MXHosts) > 0 || len(intel.Nameservers) > 0 || intel.SPF != "" || len(intel.DMARCEmails) > 0 || len(intel.Verifications) > 0
	t.cacheMu.Lock()
	if hasAny {
		cp := *intel
		t.domainIntelCache[domain] = &cp
	} else {
		t.domainIntelCache[domain] = nil
	}
	t.cacheMu.Unlock()
	if !hasAny {
		return nil
	}
	return intel
}

func classifyVerificationTXT(lowerTXT string) string {
	prefixes := []struct {
		prefix string
		label  string
	}{
		{"google-site-verification=", "google-workspace/search"},
		{"ms=", "microsoft-365"},
		{"protonmail-verification=", "protonmail"},
		{"atlassian-domain-verification=", "atlassian"},
		{"apple-domain-verification=", "apple"},
		{"facebook-domain-verification=", "meta"},
		{"stripe-verification=", "stripe"},
		{"github-domain-verification=", "github"},
		{"openai-domain-verification=", "openai"},
		{"anthropic-domain-verification=", "anthropic"},
		{"hubspot-developer-verification=", "hubspot"},
		{"zoho-verification=", "zoho"},
		{"yandex-verification=", "yandex"},
		{"_globalsign-domain-verification=", "globalsign"},
	}
	for _, p := range prefixes {
		if strings.HasPrefix(lowerTXT, p.prefix) {
			return p.label
		}
	}
	return ""
}

func extractDMARCEmails(txt string) []string {
	var out []string
	lower := strings.ToLower(txt)
	if !strings.Contains(lower, "v=dmarc1") {
		return nil
	}
	for _, part := range strings.Split(txt, ";") {
		part = strings.TrimSpace(part)
		lp := strings.ToLower(part)
		if !strings.HasPrefix(lp, "rua=") && !strings.HasPrefix(lp, "ruf=") {
			continue
		}
		val := part[4:]
		for _, item := range strings.Split(val, ",") {
			item = strings.TrimSpace(item)
			if strings.HasPrefix(strings.ToLower(item), "mailto:") {
				em := strings.TrimSpace(item[7:])
				if bang := strings.IndexByte(em, '!'); bang >= 0 {
					em = em[:bang]
				}
				em = strings.ToLower(strings.TrimSpace(em))
				if strings.Contains(em, "@") && len(em) <= 120 {
					out = append(out, em)
				}
			}
		}
	}
	return out
}

// fetchCertSpotter queries SSLMate CertSpotter's free passive CT API as a resilient fallback when crt.sh returns 503.
func (t *Tracer) fetchCertSpotter(ctx context.Context, domain string, limit int) ([]string, error) {
	if !isSafeDomain(domain) || strings.TrimSpace(t.certSpotterBase) == "" {
		return nil, nil
	}
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	u := t.certSpotterBase + "issuances?domain=" + url.QueryEscape(domain) + "&include_subdomains=true&expand=dns_names"
	if err := t.fetchJSON(ctx, u, &rows); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	for _, r := range rows {
		for _, raw := range r.DNSNames {
			name := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(raw)), "*.")
			if name != "" && isSafeDomain(name) {
				seen[name] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	t.cacheMu.Lock()
	t.crtshCache[domain] = out
	t.cacheMu.Unlock()
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// normalizeRarePortTuple returns a canonical sorted port fingerprint (e.g. "1180" or "22,111,39001")
// only when the host exposes at least one non-trivial port outside {22, 80, 443}.
func normalizeRarePortTuple(ports []int) string {
	if len(ports) == 0 {
		return ""
	}
	seen := make(map[int]struct{}, len(ports))
	uniq := make([]int, 0, len(ports))
	hasRare := false
	for _, p := range ports {
		if p <= 0 || p > 65535 {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		uniq = append(uniq, p)
		if p != 22 && p != 80 && p != 443 {
			hasRare = true
		}
	}
	if !hasRare || len(uniq) == 0 {
		return ""
	}
	sort.Ints(uniq)
	parts := make([]string, len(uniq))
	for i, p := range uniq {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

var genericDNSProviders = []string{
	"cloudflare.com", "awsdns-", "googledomains.com", "google.com", "azure-dns.",
	"digitalocean.com", "domaincontrol.com", "registrar-servers.com", "nsone.net",
	"hetzner.com", "hetzner.de", "ovh.net", "ui-dns.", "ionos.", "linode.com",
	"vultr.com", "dnsimple.com", "dynect.net", "ultradns.", "akam.net", "dns-parking.com",
}

func isGenericNameserver(ns string) bool {
	l := strings.ToLower(strings.TrimSpace(ns))
	for _, g := range genericDNSProviders {
		if strings.Contains(l, g) {
			return true
		}
	}
	return false
}

var hyperscalerAbuseDomains = map[string]bool{
	"google.com": true, "digitalocean.com": true, "cloudflare.com": true,
	"microsoft.com": true, "amazon.com": true, "support.aws.com": true,
	"ovh.net": true, "hetzner.com": true, "hetzner.de": true,
	"ionos.com": true, "contabo.de": true, "linode.com": true,
	"vultr.com": true, "constant.com": true, "oracle.com": true,
}

func extractCustomAbuseDomain(email string) string {
	if isFreemailAddress(email) || isAbuseProxyAddress(email) {
		return ""
	}
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return ""
	}
	dom := strings.ToLower(strings.TrimSpace(email[at+1:]))
	if !isSafeDomain(dom) || hyperscalerAbuseDomains[dom] {
		return ""
	}
	return dom
}

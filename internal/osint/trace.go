package osint

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxUpstreamBodyBytes = 512 * 1024 // 512 KiB hard cap on passive OSINT API responses
	traceHTTPTimeout     = 8 * time.Second
)

// TraceOptions configures a passive infrastructure attribution lookup.
type TraceOptions struct {
	SkipCT       bool     // skip crt.sh / CertSpotter Certificate Transparency lookup
	ForceDeep    bool     // override residential ethics-gate only for authorized lab targets
	MaxCTDomains int      // cap distinct CT subdomains returned (default 20)
	CampaignSig  string   // optional behavioral request/path hash from log analysis for cross-ASN clustering
	BurstBuckets []string // optional UTC minute buckets (e.g. "2026-12-21T13:48") for temporal cross-ASN sync clustering
}

// RDAPSummary contains registry ownership fields extracted from RDAP.
type RDAPSummary struct {
	Handle       string   `json:"handle,omitempty"`
	Name         string   `json:"name,omitempty"`
	Country      string   `json:"country,omitempty"`
	OrgName      string   `json:"org_name,omitempty"`
	AbuseEmails  []string `json:"abuse_emails,omitempty"`
	RegisteredAt string   `json:"registered_at,omitempty"`
}

// InternetDBSummary mirrors passive host telemetry from Shodan InternetDB (0 active packets).
type InternetDBSummary struct {
	Ports     []int    `json:"ports,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	CPEs      []string `json:"cpes,omitempty"`
	Tags      []string `json:"tags,omitempty"`
	VulnCount int      `json:"vuln_count,omitempty"`
}

// HostnameVerification records passive forward-DNS (A/AAAA) verification of an observed
// hostname from rDNS or Shodan InternetDB to distinguish live bindings from stale cloud IP reuse.
type HostnameVerification struct {
	Hostname    string   `json:"hostname"`
	ResolvedIPs []string `json:"resolved_ips,omitempty"`
	LiveMatch   bool     `json:"live_match"`
}

// TraceReport is the multi-stage passive attribution output for a single target IP.
type TraceReport struct {
	TargetIP          string                 `json:"target_ip"`
	Role              string                 `json:"role"` // residential_exit | proxy_gateway_candidate | operator_infra_candidate | datacenter_host
	Confidence        string                 `json:"confidence"`
	BGP               ASNInfo                `json:"bgp"`
	RIPEPrefix        string                 `json:"ripe_prefix,omitempty"`
	RIPEAbuseEmail    string                 `json:"ripe_abuse_email,omitempty"`
	RDAP              *RDAPSummary           `json:"rdap,omitempty"`
	Anomalies         []string               `json:"anomalies,omitempty"` // geo_drift | multi_country_arbitrage | freemail_abuse_contact | abuse_proxy_service | leased_subnet_candidate | proxy_ports_or_tags_exposed | tiny_isolated_asn | peeringdb_absent | fresh_rdap_prefix | stale_dns_ip_reuse | compromised_host_candidate
	CampaignSig       string                 `json:"campaign_sig,omitempty"`
	BurstBuckets      []string               `json:"burst_buckets,omitempty"`
	DeepPivotSkipped  string                 `json:"deep_pivot_skipped,omitempty"`
	ReverseDNS        []string               `json:"reverse_dns,omitempty"`
	InternetDB        *InternetDBSummary     `json:"internetdb,omitempty"`
	HostnameChecks    []HostnameVerification `json:"hostname_checks,omitempty"`
	DomainIntel       []DomainIntel          `json:"domain_intel,omitempty"`
	ASNFootprint      *ASNFootprint          `json:"asn_footprint,omitempty"`
	PeeringDB         *PeeringDBInfo         `json:"peeringdb,omitempty"`
	CorporateEntities []CorporateEntity      `json:"corporate_entities,omitempty"`
	RegistryHints     []string               `json:"registry_hints,omitempty"`
	OperatorDomains   []string               `json:"operator_domains,omitempty"`
	VerifiedDomains   []string               `json:"verified_domains,omitempty"`
	CTSubdomains      []string               `json:"ct_subdomains,omitempty"`
	SourcesQueried    []string               `json:"sources_queried"`
	Warnings          []string               `json:"warnings,omitempty"`
}

// Tracer performs strictly passive multi-source OSINT attribution for an IP address.
type Tracer struct {
	httpClient         *http.Client
	bgp                *BGPResolver
	rdnsLookup         func(ctx context.Context, ip string) ([]string, error)
	forwardDNSLookup   func(ctx context.Context, host string) ([]netip.Addr, error)
	mxLookup           func(ctx context.Context, domain string) ([]string, error)
	nsLookup           func(ctx context.Context, domain string) ([]string, error)
	txtLookup          func(ctx context.Context, domain string) ([]string, error)
	rdapBase           string
	ripeBase           string
	internetDBURL      string
	crtshBase          string
	certSpotterBase    string
	peeringDBBase      string
	gleifBase          string
	companiesHouseBase string

	cacheMu          sync.Mutex
	footprintCache   map[string]*ASNFootprint
	peeringCache     map[string]*PeeringDBInfo
	gleifCache       map[string][]CorporateEntity
	crtshCache       map[string][]string
	dnsCache         map[string][]string
	domainIntelCache map[string]*DomainIntel

	crtshMu   sync.Mutex
	crtshLast time.Time
}

// NewTracer creates a passive Tracer wired to public, API-key-free OSINT endpoints.
func NewTracer() *Tracer {
	return &Tracer{
		httpClient: &http.Client{
			Timeout: traceHTTPTimeout,
		},
		bgp:        NewBGPResolver(),
		rdnsLookup: net.DefaultResolver.LookupAddr,
		forwardDNSLookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		mxLookup: func(ctx context.Context, domain string) ([]string, error) {
			mxs, err := net.DefaultResolver.LookupMX(ctx, domain)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(mxs))
			for _, m := range mxs {
				out = append(out, m.Host)
			}
			return out, nil
		},
		nsLookup: func(ctx context.Context, domain string) ([]string, error) {
			nss, err := net.DefaultResolver.LookupNS(ctx, domain)
			if err != nil {
				return nil, err
			}
			out := make([]string, 0, len(nss))
			for _, n := range nss {
				out = append(out, n.Host)
			}
			return out, nil
		},
		txtLookup:          net.DefaultResolver.LookupTXT,
		rdapBase:           "https://rdap.org/ip/",
		ripeBase:           "https://stat.ripe.net/data/",
		internetDBURL:      "https://internetdb.shodan.io/",
		crtshBase:          "https://crt.sh/",
		certSpotterBase:    "https://api.certspotter.com/v1/",
		peeringDBBase:      "https://www.peeringdb.com/api/",
		gleifBase:          "https://api.gleif.org/api/v1/",
		companiesHouseBase: "https://api.company-information.service.gov.uk/",
		footprintCache:     make(map[string]*ASNFootprint),
		peeringCache:       make(map[string]*PeeringDBInfo),
		gleifCache:         make(map[string][]CorporateEntity),
		crtshCache:         make(map[string][]string),
		dnsCache:           make(map[string][]string),
		domainIntelCache:   make(map[string]*DomainIntel),
	}
}

// Trace runs a multi-stage passive attribution pipeline on a global unicast IP address.
// Rejects private/loopback/link-local addresses fail-closed to prevent SSRF or internal probing.
func (t *Tracer) Trace(ctx context.Context, rawIP string, opts TraceOptions) (TraceReport, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return TraceReport{}, fmt.Errorf("invalid IP %q: %w", rawIP, err)
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return TraceReport{}, fmt.Errorf("refusing non-global IP %q (only public unicast IPs may be traced)", ip)
	}
	if opts.MaxCTDomains <= 0 {
		opts.MaxCTDomains = 20
	}

	rep := TraceReport{
		TargetIP:     ip.String(),
		Role:         "datacenter_host",
		Confidence:   "low",
		CampaignSig:  strings.TrimSpace(opts.CampaignSig),
		BurstBuckets: append([]string(nil), opts.BurstBuckets...),
	}

	// Stage 1A: Passive BGP via Team Cymru DNS
	rep.BGP = t.bgp.LookupPrefix(ctx, ip.String())
	rep.SourcesQueried = append(rep.SourcesQueried, "team-cymru-bgp-dns")

	// Stage 1B: RIPEstat network-info & abuse-contact-finder (free, passive)
	if prefix, asns, err := t.fetchRIPENetworkInfo(ctx, ip.String()); err == nil {
		rep.SourcesQueried = append(rep.SourcesQueried, "ripestat-network-info")
		rep.RIPEPrefix = prefix
		if rep.BGP.ASN == "" && len(asns) > 0 {
			rep.BGP.ASN = "AS" + asns[0]
		}
		if rep.BGP.ASN != "" && rep.BGP.OrgName == "" {
			if org := t.bgp.lookupOrg(ctx, rep.BGP.ASN); org != "" {
				rep.BGP.OrgName = org
				if rep.BGP.NetworkClass == "unknown" {
					rep.BGP.NetworkClass = ClassifyNetworkOrg(org)
				}
			}
		}
	} else {
		rep.Warnings = append(rep.Warnings, "ripestat-network-info: "+err.Error())
	}
	if abuse, err := t.fetchRIPEAbuse(ctx, ip.String()); err == nil && abuse != "" {
		rep.SourcesQueried = append(rep.SourcesQueried, "ripestat-abuse")
		rep.RIPEAbuseEmail = abuse
	}

	// Stage 1C: RDAP registry ownership lookup
	if rdap, err := t.fetchRDAP(ctx, ip.String()); err == nil {
		rep.SourcesQueried = append(rep.SourcesQueried, "rdap")
		rep.RDAP = rdap
		if rep.BGP.NetworkClass == "unknown" && rdap.OrgName != "" {
			rep.BGP.NetworkClass = ClassifyNetworkOrg(rdap.OrgName)
		}
		if rep.BGP.NetworkClass == "unknown" && rdap.Name != "" {
			rep.BGP.NetworkClass = ClassifyNetworkOrg(rdap.Name)
		}
	} else {
		rep.Warnings = append(rep.Warnings, "rdap: "+err.Error())
	}

	// Cross-check BGP vs. RDAP for geo-drift, multi-country arbitrage, leased subnets, and freemail abuse contacts.
	countries := make(map[string]struct{})
	if c := strings.ToUpper(strings.TrimSpace(rep.BGP.Country)); len(c) == 2 {
		countries[c] = struct{}{}
	}
	if c := extractTrailingCountryCode(rep.BGP.OrgName); c != "" {
		countries[c] = struct{}{}
	}
	if rep.RDAP != nil {
		if c := strings.ToUpper(strings.TrimSpace(rep.RDAP.Country)); len(c) == 2 {
			countries[c] = struct{}{}
		}
		rdapClass := ClassifyNetworkOrg(rep.RDAP.OrgName + " " + rep.RDAP.Name)
		if (rdapClass == "residential_isp" && rep.BGP.NetworkClass == "datacenter") ||
			(rdapClass == "datacenter" && rep.BGP.NetworkClass == "residential_isp") {
			rep.Anomalies = append(rep.Anomalies, "leased_subnet_candidate")
		}
	}
	if len(countries) >= 3 {
		rep.Anomalies = append(rep.Anomalies, "multi_country_arbitrage", "geo_drift")
	} else if len(countries) == 2 {
		rep.Anomalies = append(rep.Anomalies, "geo_drift")
	}

	var allAbuseEmails []string
	if rep.RIPEAbuseEmail != "" {
		allAbuseEmails = append(allAbuseEmails, rep.RIPEAbuseEmail)
	}
	if rep.RDAP != nil {
		allAbuseEmails = append(allAbuseEmails, rep.RDAP.AbuseEmails...)
		if isFreshRDAP(rep.RDAP.RegisteredAt, time.Now().UTC()) {
			rep.Anomalies = append(rep.Anomalies, "fresh_rdap_prefix")
		}
	}
	foundFreemail, foundAbuseProxy, foundCommercialVPN := false, false, false
	for _, em := range allAbuseEmails {
		if !foundFreemail && isFreemailAddress(em) {
			rep.Anomalies = append(rep.Anomalies, "freemail_abuse_contact")
			foundFreemail = true
		}
		if !foundAbuseProxy && isAbuseProxyAddress(em) {
			rep.Anomalies = append(rep.Anomalies, "abuse_proxy_service")
			foundAbuseProxy = true
		}
		if isCommercialVPNAbuse(em) {
			foundCommercialVPN = true
		}
	}
	// Commercial VPN exits (e.g. PrivadoVPN/Mullvad hosted on ISP-named networks) are infrastructure, not private homes.
	if foundCommercialVPN && rep.BGP.NetworkClass == "residential_isp" {
		rep.BGP.NetworkClass = "datacenter"
	}

	// Ethics Gate: stop deep host pivoting on consumer residential/mobile exits by default.
	if (rep.BGP.NetworkClass == "residential_isp" || rep.BGP.NetworkClass == "mobile") && !opts.ForceDeep {
		rep.Role = "residential_exit"
		rep.Confidence = "high"
		rep.DeepPivotSkipped = "residential_or_mobile_ethics_gate"
		return rep, nil
	}

	// Stage 2A: Passive reverse DNS
	if t.rdnsLookup != nil {
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		names, err := t.rdnsLookup(rctx, ip.String())
		cancel()
		if err == nil && len(names) > 0 {
			rep.SourcesQueried = append(rep.SourcesQueried, "passive-rdns")
			for _, n := range names {
				clean := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
				if clean != "" {
					rep.ReverseDNS = append(rep.ReverseDNS, clean)
				}
			}
		}
	}

	// Stage 2B: Shodan InternetDB (passive pre-indexed ports, hostnames, tags, CPEs)
	if idb, err := t.fetchInternetDB(ctx, ip.String()); err == nil {
		rep.SourcesQueried = append(rep.SourcesQueried, "shodan-internetdb")
		rep.InternetDB = idb
		if hasProxySignals(idb) {
			rep.Anomalies = append(rep.Anomalies, "proxy_ports_or_tags_exposed")
		}
	} else {
		rep.Warnings = append(rep.Warnings, "shodan-internetdb: "+err.Error())
	}

	// Stage 2C: Extract non-generic hostnames, verify live forward DNS (IP-reuse guard),
	// and pivot verified operator domains via Certificate Transparency (crt.sh).
	var allHostnames []string
	allHostnames = append(allHostnames, rep.ReverseDNS...)
	if rep.InternetDB != nil {
		allHostnames = append(allHostnames, rep.InternetDB.Hostnames...)
	}
	nonGenericHosts := extractNonGenericHostnames(allHostnames, 6)
	rep.OperatorDomains = extractOperatorDomains(nonGenericHosts)

	ctDomains := rep.OperatorDomains
	if t.forwardDNSLookup != nil && len(nonGenericHosts) > 0 {
		rep.SourcesQueried = append(rep.SourcesQueried, "passive-forward-dns")
		var liveHosts []string
		for _, host := range nonGenericHosts {
			resolved := t.lookupForwardDNS(ctx, host)
			matched := false
			for _, rip := range resolved {
				if rip == ip.String() {
					matched = true
					break
				}
			}
			rep.HostnameChecks = append(rep.HostnameChecks, HostnameVerification{
				Hostname:    host,
				ResolvedIPs: resolved,
				LiveMatch:   matched,
			})
			if matched {
				liveHosts = append(liveHosts, host)
			}
		}
		rep.VerifiedDomains = extractOperatorDomains(liveHosts)
		if len(rep.VerifiedDomains) == 0 {
			rep.Anomalies = append(rep.Anomalies, "stale_dns_ip_reuse")
		}
		ctDomains = rep.VerifiedDomains
	}

	if !opts.SkipCT && len(ctDomains) > 0 {
		seenCT := make(map[string]struct{})
		usedCrtSh, usedCertSpotter := false, false
		for i, dom := range ctDomains {
			if i >= 2 { // bound upstream CT queries to top 2 verified operator domains
				break
			}
			subs, err := t.fetchCrtSh(ctx, dom, opts.MaxCTDomains)
			if err != nil {
				rep.Warnings = append(rep.Warnings, "crt.sh("+dom+"): "+err.Error())
				// Resilient passive CT fallback via SSLMate CertSpotter
				if csSubs, csErr := t.fetchCertSpotter(ctx, dom, opts.MaxCTDomains); csErr == nil && len(csSubs) > 0 {
					usedCertSpotter = true
					subs = csSubs
				} else {
					if csErr != nil {
						rep.Warnings = append(rep.Warnings, "certspotter("+dom+"): "+csErr.Error())
					}
					continue
				}
			} else {
				usedCrtSh = true
			}
			for _, s := range subs {
				seenCT[s] = struct{}{}
			}
		}
		if usedCrtSh {
			rep.SourcesQueried = append(rep.SourcesQueried, "crt.sh")
		}
		if usedCertSpotter {
			rep.SourcesQueried = append(rep.SourcesQueried, "certspotter-ct")
		}
		for s := range seenCT {
			rep.CTSubdomains = append(rep.CTSubdomains, s)
		}
		sort.Strings(rep.CTSubdomains)
		if len(rep.CTSubdomains) > opts.MaxCTDomains {
			rep.CTSubdomains = rep.CTSubdomains[:opts.MaxCTDomains]
		}
	}

	// Stage 2C-3: Recursive passive DNS intel (MX, NS, SPF, DMARC rua=, verification TXT)
	// on live-verified domains + custom non-hyperscaler abuse domains.
	intelSeen := make(map[string]struct{})
	for i, dom := range rep.VerifiedDomains {
		if i >= 2 {
			break
		}
		if di := t.fetchDomainIntel(ctx, dom, "verified_host"); di != nil {
			intelSeen[dom] = struct{}{}
			rep.DomainIntel = append(rep.DomainIntel, *di)
		}
	}
	for _, em := range allAbuseEmails {
		if dom := extractCustomAbuseDomain(em); dom != "" {
			if _, ok := intelSeen[dom]; !ok {
				if di := t.fetchDomainIntel(ctx, dom, "abuse_domain"); di != nil {
					intelSeen[dom] = struct{}{}
					rep.DomainIntel = append(rep.DomainIntel, *di)
				}
			}
			break
		}
	}
	if len(rep.DomainIntel) > 0 {
		rep.SourcesQueried = append(rep.SourcesQueried, "passive-domain-dns")
	}

	// Stage 2D: ASN Footprint (announced prefixes + upstream transit providers), PeeringDB & Corporate Registries
	if rep.BGP.ASN != "" {
		if fp, err := t.fetchASNFootprint(ctx, rep.BGP.ASN); err == nil && fp != nil {
			rep.SourcesQueried = append(rep.SourcesQueried, "ripestat-asn-footprint")
			rep.ASNFootprint = fp
			hasHighRisk := false
			for _, a := range rep.Anomalies {
				if a == "freemail_abuse_contact" || a == "multi_country_arbitrage" {
					hasHighRisk = true
					break
				}
			}
			if hasHighRisk && fp.AnnouncedPrefixCount > 0 && fp.AnnouncedPrefixCount <= 5 && len(fp.Upstreams) <= 3 {
				rep.Anomalies = append(rep.Anomalies, "tiny_isolated_asn")
			}
		}
		if pdb, err := t.fetchPeeringDB(ctx, rep.BGP.ASN); err == nil {
			rep.SourcesQueried = append(rep.SourcesQueried, "peeringdb")
			if pdb != nil {
				rep.PeeringDB = pdb
			} else if rep.ASNFootprint != nil && rep.ASNFootprint.AnnouncedPrefixCount > 0 && rep.ASNFootprint.AnnouncedPrefixCount <= 100 {
				rep.Anomalies = append(rep.Anomalies, "peeringdb_absent")
			}
		}
	}

	rdapOrg, rdapCountry := "", ""
	if rep.RDAP != nil {
		rdapOrg = rep.RDAP.OrgName
		rdapCountry = rep.RDAP.Country
	}
	seenCorp := make(map[string]struct{})
	addCorp := func(ce CorporateEntity) {
		key := ce.Source + "|" + ce.PublicRecordURL + "|" + ce.LegalName
		if _, ok := seenCorp[key]; ok {
			return
		}
		seenCorp[key] = struct{}{}
		rep.CorporateEntities = append(rep.CorporateEntities, ce)
	}
	for i, cand := range extractCorporateCandidates(rep.BGP.OrgName, rdapOrg) {
		if i >= 2 {
			break
		}
		if gleifHits, err := t.fetchGLEIF(ctx, cand); err == nil && len(gleifHits) > 0 {
			if i == 0 {
				rep.SourcesQueried = append(rep.SourcesQueried, "gleif-lei")
			}
			for _, g := range gleifHits {
				addCorp(g)
			}
		}
		if looksLikeUKCompany(cand, rep.BGP.OrgName, rdapCountry) {
			if chEnt, err := t.fetchUKCompaniesHouse(ctx, cand); err == nil && chEnt != nil {
				rep.SourcesQueried = append(rep.SourcesQueried, "uk-companies-house")
				addCorp(*chEnt)
			} else {
				rep.RegistryHints = append(rep.RegistryHints,
					"UK Companies House: https://find-and-update.company-information.service.gov.uk/search?q="+url.QueryEscape(cand))
			}
		}
	}

	if hasCompromisedHostSignals(rep) {
		rep.Anomalies = append(rep.Anomalies, "compromised_host_candidate")
	}

	// Final attribution classification (require live DNS verification when hostnames were checked)
	hasActiveOperatorDomain := len(rep.VerifiedDomains) > 0 || (len(rep.HostnameChecks) == 0 && len(rep.OperatorDomains) > 0)
	switch {
	case rep.InternetDB != nil && hasProxySignals(rep.InternetDB):
		rep.Role = "proxy_gateway_candidate"
		rep.Confidence = "high"
	case hasActiveOperatorDomain || len(rep.CTSubdomains) > 0:
		rep.Role = "operator_infra_candidate"
		rep.Confidence = "medium"
	default:
		rep.Role = "datacenter_host"
		rep.Confidence = "medium"
	}

	return rep, nil
}

func (t *Tracer) fetchJSON(ctx context.Context, targetURL string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "ariadne-passive-osint/1.0")
	req.Header.Set("Accept", "application/json")

	resp, err := t.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	limited := io.LimitReader(resp.Body, maxUpstreamBodyBytes)
	return json.NewDecoder(limited).Decode(out)
}

func (t *Tracer) fetchRIPENetworkInfo(ctx context.Context, ip string) (string, []string, error) {
	var body struct {
		Data struct {
			Prefix string   `json:"prefix"`
			ASNs   []string `json:"asns"`
		} `json:"data"`
	}
	u := t.ripeBase + "network-info/data.json?resource=" + url.QueryEscape(ip)
	if err := t.fetchJSON(ctx, u, &body); err != nil {
		return "", nil, err
	}
	return body.Data.Prefix, body.Data.ASNs, nil
}

func (t *Tracer) fetchRIPEAbuse(ctx context.Context, ip string) (string, error) {
	var body struct {
		Data struct {
			AbuseContacts []string `json:"abuse_contacts"`
		} `json:"data"`
	}
	u := t.ripeBase + "abuse-contact-finder/data.json?resource=" + url.QueryEscape(ip)
	if err := t.fetchJSON(ctx, u, &body); err != nil {
		return "", err
	}
	for _, c := range body.Data.AbuseContacts {
		c = strings.TrimSpace(strings.ToLower(c))
		if c != "" {
			return c, nil
		}
	}
	return "", nil
}

func (t *Tracer) fetchRDAP(ctx context.Context, ip string) (*RDAPSummary, error) {
	var raw struct {
		Handle   string `json:"handle"`
		Name     string `json:"name"`
		Country  string `json:"country"`
		Events   []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
		Entities []struct {
			Roles      []string `json:"roles"`
			VCardArray []any    `json:"vcardArray"`
		} `json:"entities"`
	}
	if err := t.fetchJSON(ctx, t.rdapBase+url.PathEscape(ip), &raw); err != nil {
		return nil, err
	}
	sum := &RDAPSummary{
		Handle:  strings.TrimSpace(raw.Handle),
		Name:    strings.TrimSpace(raw.Name),
		Country: strings.TrimSpace(raw.Country),
	}
	for _, ev := range raw.Events {
		if strings.EqualFold(ev.Action, "registration") {
			sum.RegisteredAt = ev.Date
			break
		}
	}
	emailSet := make(map[string]struct{})
	for _, ent := range raw.Entities {
		fn, emails := parseVCard(ent.VCardArray)
		if sum.OrgName == "" && fn != "" {
			sum.OrgName = fn
		}
		for _, em := range emails {
			emailSet[em] = struct{}{}
		}
	}
	for em := range emailSet {
		sum.AbuseEmails = append(sum.AbuseEmails, em)
	}
	sort.Strings(sum.AbuseEmails)
	return sum, nil
}

func parseVCard(vcard []any) (string, []string) {
	if len(vcard) < 2 {
		return "", nil
	}
	entries, ok := vcard[1].([]any)
	if !ok {
		return "", nil
	}
	var fn string
	var emails []string
	for _, item := range entries {
		row, ok := item.([]any)
		if !ok || len(row) < 4 {
			continue
		}
		key, _ := row[0].(string)
		val, _ := row[3].(string)
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		switch strings.ToLower(key) {
		case "fn":
			if fn == "" {
				fn = val
			}
		case "email":
			emails = append(emails, strings.ToLower(val))
		}
	}
	return fn, emails
}

func (t *Tracer) fetchInternetDB(ctx context.Context, ip string) (*InternetDBSummary, error) {
	var raw struct {
		Ports     []int    `json:"ports"`
		Hostnames []string `json:"hostnames"`
		CPEs      []string `json:"cpes"`
		Tags      []string `json:"tags"`
		Vulns     []string `json:"vulns"`
	}
	if err := t.fetchJSON(ctx, t.internetDBURL+url.PathEscape(ip), &raw); err != nil {
		return nil, err
	}
	sort.Ints(raw.Ports)
	sort.Strings(raw.Hostnames)
	sort.Strings(raw.Tags)
	return &InternetDBSummary{
		Ports:     raw.Ports,
		Hostnames: raw.Hostnames,
		CPEs:      raw.CPEs,
		Tags:      raw.Tags,
		VulnCount: len(raw.Vulns),
	}, nil
}

func (t *Tracer) fetchCrtSh(ctx context.Context, domain string, limit int) ([]string, error) {
	if !isSafeDomain(domain) {
		return nil, errors.New("invalid domain")
	}
	t.cacheMu.Lock()
	if cached, ok := t.crtshCache[domain]; ok {
		t.cacheMu.Unlock()
		n := len(cached)
		if n > limit {
			n = limit
		}
		return append([]string(nil), cached[:n]...), nil
	}
	t.cacheMu.Unlock()

	// Polite rate-limit for remote crt.sh to prevent 503 bursts under concurrent batches
	if !strings.Contains(t.crtshBase, "127.0.0.1") && !strings.Contains(t.crtshBase, "localhost") {
		t.crtshMu.Lock()
		wait := 800*time.Millisecond - time.Since(t.crtshLast)
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				t.crtshMu.Unlock()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		t.crtshLast = time.Now()
		t.crtshMu.Unlock()
	}

	var rows []struct {
		NameValue string `json:"name_value"`
	}
	u := t.crtshBase + "?q=" + url.QueryEscape("%."+domain) + "&output=json"
	if err := t.fetchJSON(ctx, u, &rows); err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	for _, r := range rows {
		for _, line := range strings.Split(r.NameValue, "\n") {
			name := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(line)), "*.")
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

func hasProxySignals(idb *InternetDBSummary) bool {
	if idb == nil {
		return false
	}
	for _, tag := range idb.Tags {
		lt := strings.ToLower(tag)
		if lt == "proxy" || lt == "vpn" || lt == "tor" || lt == "scanner" {
			return true
		}
	}
	proxyPorts := map[int]bool{1080: true, 3128: true, 8080: true, 8118: true, 8888: true, 9050: true}
	for _, p := range idb.Ports {
		if proxyPorts[p] {
			return true
		}
	}
	return false
}

// Generic hosting/cloud provider rDNS zones are skipped during CT pivoting to avoid noisy multi-tenant results.
var genericProviderZones = []string{
	"amazonaws.com", "googleusercontent.com", "cloudapp.net", "azure.com",
	"leaseweb.net", "leaseweb.com", "hetzner.de", "your-server.de",
	"digitalocean.com", "linodeusercontent.com", "vultrusercontent.com",
	"ovh.net", "ovh.ca", "contaboserver.net", "cloudfront.net",
	"scalaxy.net", "akamai.net", "akamaitechnologies.com",
}

func (t *Tracer) lookupForwardDNS(ctx context.Context, host string) []string {
	if t.forwardDNSLookup == nil || !isSafeDomain(host) {
		return nil
	}
	t.cacheMu.Lock()
	if cached, ok := t.dnsCache[host]; ok {
		t.cacheMu.Unlock()
		return append([]string(nil), cached...)
	}
	t.cacheMu.Unlock()

	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	addrs, err := t.forwardDNSLookup(dctx, host)
	cancel()

	seen := make(map[string]struct{})
	var out []string
	if err == nil {
		for _, a := range addrs {
			s := a.Unmap().String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
		sort.Strings(out)
	}

	t.cacheMu.Lock()
	t.dnsCache[host] = out
	t.cacheMu.Unlock()
	return append([]string(nil), out...)
}

func extractNonGenericHostnames(hostnames []string, limit int) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, h := range hostnames {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if !isSafeDomain(h) {
			continue
		}
		isGeneric := false
		for _, g := range genericProviderZones {
			if h == g || strings.HasSuffix(h, "."+g) {
				isGeneric = true
				break
			}
		}
		if isGeneric {
			continue
		}
		if _, ok := seen[h]; ok {
			continue
		}
		seen[h] = struct{}{}
		out = append(out, h)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func extractOperatorDomains(hostnames []string) []string {
	seen := make(map[string]struct{})
	for _, h := range hostnames {
		h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
		if !isSafeDomain(h) {
			continue
		}
		isGeneric := false
		for _, g := range genericProviderZones {
			if h == g || strings.HasSuffix(h, "."+g) {
				isGeneric = true
				break
			}
		}
		if isGeneric {
			continue
		}
		parts := strings.Split(h, ".")
		if len(parts) < 2 {
			continue
		}
		base := parts[len(parts)-2] + "." + parts[len(parts)-1]
		// Preserve common two-part ccSLDs (e.g. co.uk, com.br)
		if len(parts) >= 3 && (parts[len(parts)-2] == "co" || parts[len(parts)-2] == "com" || parts[len(parts)-2] == "net" || parts[len(parts)-2] == "org") && len(parts[len(parts)-1]) == 2 {
			base = parts[len(parts)-3] + "." + base
		}
		seen[base] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func isSafeDomain(d string) bool {
	if len(d) < 3 || len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for i := 0; i < len(d); i++ {
		c := d[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func extractTrailingCountryCode(org string) string {
	org = strings.TrimSpace(org)
	if len(org) < 4 {
		return ""
	}
	idx := strings.LastIndex(org, ",")
	if idx < 0 {
		return ""
	}
	cc := strings.ToUpper(strings.TrimSpace(org[idx+1:]))
	if len(cc) == 2 && cc[0] >= 'A' && cc[0] <= 'Z' && cc[1] >= 'A' && cc[1] <= 'Z' {
		return cc
	}
	return ""
}

func isFreemailAddress(email string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	dom := strings.ToLower(strings.TrimSpace(email[at+1:]))
	for _, f := range []string{
		"gmail.com", "googlemail.com", "proton.me", "protonmail.com", "pm.me",
		"yandex.ru", "yandex.com", "mail.ru", "outlook.com", "hotmail.com",
		"yahoo.com", "tutanota.com", "tuta.io", "tuta.com", "gmx.de", "gmx.net",
		"web.de", "icloud.com", "atomicmail.io", "cock.li", "riseup.net",
		"mailfence.com", "startmail.com", "skiff.com",
	} {
		if dom == f {
			return true
		}
	}
	return false
}

func isAbuseProxyAddress(email string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	dom := strings.ToLower(strings.TrimSpace(email[at+1:]))
	for _, p := range []string{"abuseradar.com", "abuse-contact.com"} {
		if dom == p {
			return true
		}
	}
	return false
}

func isCommercialVPNAbuse(email string) bool {
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	dom := strings.ToLower(strings.TrimSpace(email[at+1:]))
	for _, v := range []string{
		"privadovpn.com", "mullvad.net", "nordvpn.com", "protonvpn.com",
		"surfshark.com", "expressvpn.com", "ivpn.net", "privateinternetaccess.com",
		"cyberghostvpn.com", "windscribe.com",
	} {
		if dom == v || strings.HasSuffix(dom, "."+v) {
			return true
		}
	}
	return strings.Contains(dom, "vpn.") || strings.Contains(dom, "vpn-")
}

func isFreshRDAP(registeredAt string, now time.Time) bool {
	s := strings.TrimSpace(registeredAt)
	if s == "" {
		return false
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if ts, err := time.Parse(layout, s); err == nil {
			age := now.Sub(ts)
			return age >= 0 && age < 540*24*time.Hour // < ~18 months
		}
	}
	return false
}

func hasCompromisedHostSignals(rep TraceReport) bool {
	if len(rep.VerifiedDomains) == 0 || rep.InternetDB == nil {
		return false
	}
	if rep.InternetDB.VulnCount >= 3 {
		return true
	}
	sensitivePorts := map[int]bool{
		3306: true, 5432: true, 6379: true, 9200: true, 27017: true, 3389: true, 10250: true,
	}
	for _, p := range rep.InternetDB.Ports {
		if sensitivePorts[p] {
			return true
		}
	}
	return false
}

var majorTransitASNs = map[string]bool{
	"AS174": true, "AS2914": true, "AS1299": true, "AS3356": true,
	"AS6939": true, "AS6453": true, "AS3257": true, "AS6762": true,
	"AS15169": true, "AS396982": true, "AS19527": true, "AS7018": true,
	"AS3320": true, "AS1239": true, "AS5511": true, "AS1273": true,
	"AS6461": true, "AS9002": true,
}

// InfraCluster links multiple traced IPs across distinct ASNs via shared RDAP/abuse/domain/upstream/campaign/port/temporal anchors.
type InfraCluster struct {
	AnchorType string   `json:"anchor_type"` // abuse_email | rdap_netname_prefix | operator_domain | shared_upstream | behavioral_campaign | port_tuple | temporal_burst | dmarc_email | custom_ns | asn
	Anchor     string   `json:"anchor"`
	IPs        []string `json:"ips"`
	ASNs       []string `json:"asns,omitempty"`
	CrossASN   bool     `json:"cross_asn"`
}

// ClusterTraces identifies shared infrastructure anchors across multiple TraceReports,
// surfacing cross-ASN operators (e.g. identical abuse contact or RDAP netname family across two ASNs).
func ClusterTraces(reports []TraceReport) []InfraCluster {
	type bucket struct {
		anchorType string
		anchor     string
		ips        map[string]struct{}
		asns       map[string]struct{}
	}
	buckets := make(map[string]*bucket)
	add := func(kind, anchor, ip, asn string) {
		anchor = strings.TrimSpace(strings.ToLower(anchor))
		if anchor == "" {
			return
		}
		key := kind + ":" + anchor
		b := buckets[key]
		if b == nil {
			b = &bucket{
				anchorType: kind,
				anchor:     anchor,
				ips:        make(map[string]struct{}),
				asns:       make(map[string]struct{}),
			}
			buckets[key] = b
		}
		b.ips[ip] = struct{}{}
		if asn != "" {
			b.asns[asn] = struct{}{}
		}
	}

	for _, r := range reports {
		if r.BGP.ASN != "" {
			add("asn", r.BGP.ASN, r.TargetIP, r.BGP.ASN)
		}
		if r.RIPEAbuseEmail != "" {
			add("abuse_email", r.RIPEAbuseEmail, r.TargetIP, r.BGP.ASN)
		}
		if r.RDAP != nil {
			for _, em := range r.RDAP.AbuseEmails {
				add("abuse_email", em, r.TargetIP, r.BGP.ASN)
			}
			if pref := normalizeNetNamePrefix(r.RDAP.Name); pref != "" {
				add("rdap_netname_prefix", pref, r.TargetIP, r.BGP.ASN)
			}
		}
		doms := r.OperatorDomains
		if len(r.HostnameChecks) > 0 {
			doms = r.VerifiedDomains
		}
		for _, dom := range doms {
			add("operator_domain", dom, r.TargetIP, r.BGP.ASN)
		}
		if r.CampaignSig != "" {
			add("behavioral_campaign", r.CampaignSig, r.TargetIP, r.BGP.ASN)
		}
		for _, tb := range r.BurstBuckets {
			add("temporal_burst", tb, r.TargetIP, r.BGP.ASN)
		}
		if r.InternetDB != nil {
			if pt := normalizeRarePortTuple(r.InternetDB.Ports); pt != "" {
				add("port_tuple", pt, r.TargetIP, r.BGP.ASN)
			}
		}
		for _, di := range r.DomainIntel {
			for _, em := range di.DMARCEmails {
				add("dmarc_email", em, r.TargetIP, r.BGP.ASN)
			}
			for _, ns := range di.Nameservers {
				if !isGenericNameserver(ns) {
					add("custom_ns", ns, r.TargetIP, r.BGP.ASN)
				}
			}
		}
		if r.ASNFootprint != nil {
			for _, u := range r.ASNFootprint.Upstreams {
				if u.ASN == "" || majorTransitASNs[strings.ToUpper(u.ASN)] {
					continue
				}
				label := u.ASN
				if u.OrgName != "" {
					label = u.ASN + " (" + u.OrgName + ")"
				}
				add("shared_upstream", label, r.TargetIP, r.BGP.ASN)
			}
		}
	}

	var out []InfraCluster
	for _, b := range buckets {
		if len(b.ips) < 2 {
			continue
		}
		// Shared upstream clusters are only meaningful when linking >=2 distinct customer ASNs.
		if b.anchorType == "shared_upstream" && len(b.asns) < 2 {
			continue
		}
		// Temporal bursts require >=3 distinct ASNs in the exact same minute to avoid coincidental overlap.
		if b.anchorType == "temporal_burst" && len(b.asns) < 3 {
			continue
		}
		ips := make([]string, 0, len(b.ips))
		for ip := range b.ips {
			ips = append(ips, ip)
		}
		sort.Strings(ips)
		asns := make([]string, 0, len(b.asns))
		for a := range b.asns {
			asns = append(asns, a)
		}
		sort.Strings(asns)
		out = append(out, InfraCluster{
			AnchorType: b.anchorType,
			Anchor:     b.anchor,
			IPs:        ips,
			ASNs:       asns,
			CrossASN:   len(asns) >= 2,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CrossASN != out[j].CrossASN {
			return out[i].CrossASN
		}
		if len(out[i].IPs) != len(out[j].IPs) {
			return len(out[i].IPs) > len(out[j].IPs)
		}
		return out[i].Anchor < out[j].Anchor
	})
	return out
}

// normalizeNetNamePrefix strips trailing 2-letter region/country suffixes (e.g. "CLOUD-NETWORK-DE" -> "cloud-network").
func normalizeNetNamePrefix(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	if len(s) < 6 {
		return ""
	}
	parts := strings.Split(s, "-")
	if len(parts) >= 2 {
		last := parts[len(parts)-1]
		if len(last) == 2 && last[0] >= 'a' && last[0] <= 'z' && last[1] >= 'a' && last[1] <= 'z' {
			pref := strings.Join(parts[:len(parts)-1], "-")
			if len(pref) >= 5 {
				return pref
			}
		}
	}
	return ""
}

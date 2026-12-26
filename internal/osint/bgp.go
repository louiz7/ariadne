package osint

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// ASNInfo holds passively resolved BGP routing metadata for an IP or /24 prefix.
type ASNInfo struct {
	ASN          string `json:"asn"`
	Prefix       string `json:"bgp_prefix,omitempty"`
	Country      string `json:"country,omitempty"`
	OrgName      string `json:"org_name,omitempty"`
	NetworkClass string `json:"network_class"` // residential_isp | mobile | datacenter | unknown
}

// BGPResolver performs strictly passive DNS-based ASN lookups via Team Cymru
// (origin.asn.cymru.com & asn.cymru.com). Zero packets are ever sent to exit IPs.
type BGPResolver struct {
	resolver *net.Resolver
	mu       sync.Mutex
	cache    map[string]ASNInfo
	orgCache map[string]string
}

// NewBGPResolver constructs a cached passive BGP ASN resolver.
func NewBGPResolver() *BGPResolver {
	return &BGPResolver{
		resolver: net.DefaultResolver,
		cache:    make(map[string]ASNInfo),
		orgCache: make(map[string]string),
	}
}

// LookupPrefix resolves a truncated /24 IPv4 prefix (or single IPv4) via Team Cymru DNS TXT records.
func (r *BGPResolver) LookupPrefix(ctx context.Context, prefixOrIP string) ASNInfo {
	key := strings.TrimSpace(prefixOrIP)
	r.mu.Lock()
	if hit, ok := r.cache[key]; ok {
		r.mu.Unlock()
		return hit
	}
	r.mu.Unlock()

	var addr netip.Addr
	if p, err := netip.ParsePrefix(key); err == nil {
		addr = p.Masked().Addr().Unmap()
	} else if a, err := netip.ParseAddr(key); err == nil {
		addr = a.Unmap()
	}
	if !addr.IsValid() || !addr.Is4() {
		return ASNInfo{NetworkClass: "unknown"}
	}
	b := addr.As4()
	// Query .1 inside the /24 when given a masked network address (.0).
	lastOctet := b[3]
	if lastOctet == 0 {
		lastOctet = 1
	}
	query := fmt.Sprintf("%d.%d.%d.%d.origin.asn.cymru.com", lastOctet, b[2], b[1], b[0])

	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	txts, err := r.resolver.LookupTXT(cctx, query)
	if err != nil || len(txts) == 0 {
		return ASNInfo{NetworkClass: "unknown"}
	}

	// Format: "13999 | 177.225.0.0/16 | MX | lacnic | 2011-04-12"
	parts := strings.Split(txts[0], "|")
	info := ASNInfo{NetworkClass: "unknown"}
	if len(parts) >= 1 {
		asnField := strings.Fields(strings.TrimSpace(parts[0]))
		if len(asnField) > 0 && isAllDigits(asnField[0]) {
			info.ASN = "AS" + asnField[0]
		}
	}
	if len(parts) >= 2 {
		info.Prefix = strings.TrimSpace(parts[1])
	}
	if len(parts) >= 3 {
		info.Country = strings.TrimSpace(parts[2])
	}
	if info.ASN != "" {
		info.OrgName = r.lookupOrg(ctx, info.ASN)
		info.NetworkClass = ClassifyNetworkOrg(info.OrgName)
	}

	r.mu.Lock()
	r.cache[key] = info
	r.mu.Unlock()
	return info
}

func (r *BGPResolver) lookupOrg(ctx context.Context, asn string) string {
	r.mu.Lock()
	if org, ok := r.orgCache[asn]; ok {
		r.mu.Unlock()
		return org
	}
	r.mu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	txts, err := r.resolver.LookupTXT(cctx, strings.ToLower(asn)+".asn.cymru.com")
	if err != nil || len(txts) == 0 {
		return ""
	}
	// Format: "13999 | MX | lacnic | 2000-01-01 | Mega Cable, S.A. de C.V., MX"
	parts := strings.Split(txts[0], "|")
	org := ""
	if len(parts) >= 5 {
		org = strings.TrimSpace(parts[4])
	}
	r.mu.Lock()
	r.orgCache[asn] = org
	r.mu.Unlock()
	return org
}

func isAllDigits(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ClassifyNetworkOrg applies transparent, keyword-based network-class heuristics to an ASN org string.
func ClassifyNetworkOrg(orgName string) string {
	s := strings.ToLower(strings.TrimSpace(orgName))
	if s == "" {
		return "unknown"
	}
	dcKeywords := []string{
		"hosting", "datacenter", "data center", "cloud", "vps", "server",
		"leaseweb", "hetzner", "digitalocean", "amazon", "aws", "ovh",
		"linode", "akamai", "vultr", "contabo", "scalaxy", "choopa",
		"m247", "datapacket", "colocation", "colo ", "microsoft", "oracle",
		"alibaba", "tencent", "google llc", "cloudflare", "fastly",
		"dmzhost", "host24", "srv limited", "techoff", "3nt", "cloud-network",
	}
	for _, kw := range dcKeywords {
		if strings.Contains(s, kw) {
			return "datacenter"
		}
	}
	mobileKeywords := []string{
		"mobile", "cellular", "wireless", "vodafone", "t-mobile", "telefonica moviles",
		"movistar", "claro", "wom ", "verizon wireless", "at&t mobility", "orange ",
		"mtn ", "airtel", "rain group", "techtel",
	}
	for _, kw := range mobileKeywords {
		if strings.Contains(s, kw) {
			return "mobile"
		}
	}
	resKeywords := []string{
		"telecom", "telekom", "cable", "broadband", "fiber", "fibre", "ftth",
		"internet", "isp", "net ", "comunicac", "telefon", "earthlink", "comcast",
		"charter", "cox ", "bt ", "virgin media", "swisscom", "proximus", "telmex",
		"mega cable", "ufinet", "etb",
	}
	for _, kw := range resKeywords {
		if strings.Contains(s, kw) {
			return "residential_isp"
		}
	}
	return "unknown"
}

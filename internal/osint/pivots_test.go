package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestTracerCertSpotterFallbackAndPassiveDomainIntel(t *testing.T) {
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-1","name":"OPS-NET","country":"DE"}`))
	}))
	defer rdapSrv.Close()

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "abuse") {
			_, _ = w.Write([]byte(`{"data":{"abuse_contacts":["abuse@shadow-host.example"]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["64530"]}}`))
	}))
	defer ripeSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ports":[1180],"hostnames":["node1.bot-ops.example"],"tags":[]}`))
	}))
	defer idbSrv.Close()

	crtFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer crtFailSrv.Close()

	certSpotterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"dns_names":["*.bot-ops.example","c2.bot-ops.example"]}]`))
	}))
	defer certSpotterSrv.Close()

	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer emptySrv.Close()

	tr := NewTracer()
	tr.rdapBase = rdapSrv.URL + "/"
	tr.ripeBase = ripeSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.crtshBase = crtFailSrv.URL + "/"
	tr.certSpotterBase = certSpotterSrv.URL + "/"
	tr.peeringDBBase = emptySrv.URL + "/"
	tr.gleifBase = emptySrv.URL + "/"
	tr.rdnsLookup = nil
	tr.forwardDNSLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.30")}, nil
	}
	tr.mxLookup = func(ctx context.Context, dom string) ([]string, error) {
		return []string{"mail.protonmail.ch."}, nil
	}
	tr.nsLookup = func(ctx context.Context, dom string) ([]string, error) {
		return []string{"ns1.custom-ops.example.", "ns1.cloudflare.com."}, nil
	}
	tr.txtLookup = func(ctx context.Context, dom string) ([]string, error) {
		if strings.HasPrefix(dom, "_dmarc.") {
			return []string{"v=DMARC1; p=reject; rua=mailto:OpsAdmin@hidden-corp.example!10m"}, nil
		}
		return []string{"v=spf1 include:_spf.protonmail.ch ~all", "protonmail-verification=abc123"}, nil
	}
	tr.bgp.cache["198.51.100.30"] = ASNInfo{ASN: "AS64530", Country: "DE", OrgName: "Shadow Host Ltd, DE", NetworkClass: "datacenter"}

	rep, err := tr.Trace(context.Background(), "198.51.100.30", TraceOptions{})
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	if len(rep.CTSubdomains) != 2 || rep.CTSubdomains[1] != "c2.bot-ops.example" {
		t.Fatalf("expected CertSpotter fallback CT subdomains, got %v", rep.CTSubdomains)
	}
	if len(rep.DomainIntel) != 2 {
		t.Fatalf("expected 2 DomainIntel entries (verified_host + abuse_domain), got %+v", rep.DomainIntel)
	}
	di := rep.DomainIntel[0]
	if len(di.DMARCEmails) != 1 || di.DMARCEmails[0] != "opsadmin@hidden-corp.example" {
		t.Fatalf("expected DMARC email extraction, got %+v", di.DMARCEmails)
	}
	if len(di.Verifications) != 1 || di.Verifications[0] != "protonmail" {
		t.Fatalf("expected protonmail verification tag, got %+v", di.Verifications)
	}
}

func TestClusterTracesPortTupleTemporalBurstDMARCAndCustomNS(t *testing.T) {
	if got := normalizeRarePortTuple([]int{443, 22, 80}); got != "" {
		t.Fatalf("expected trivial web/ssh port tuple to be ignored, got %q", got)
	}
	if got := normalizeRarePortTuple([]int{39001, 22, 111}); got != "22,111,39001" {
		t.Fatalf("unexpected rare port tuple %q", got)
	}

	reports := []TraceReport{
		{
			TargetIP:     "198.51.100.1",
			BGP:          ASNInfo{ASN: "AS64501"},
			BurstBuckets: []string{"2026-12-21T13:48", "2026-12-21T14:00"},
			InternetDB:   &InternetDBSummary{Ports: []int{1180}},
			DomainIntel:  []DomainIntel{{Domain: "a.example", DMARCEmails: []string{"sec@shared.example"}, Nameservers: []string{"ns1.shared-ops.example", "ada.ns.cloudflare.com"}}},
		},
		{
			TargetIP:     "203.0.113.2",
			BGP:          ASNInfo{ASN: "AS64502"},
			BurstBuckets: []string{"2026-12-21T13:48", "2026-12-21T14:00"},
			InternetDB:   &InternetDBSummary{Ports: []int{1180}},
			DomainIntel:  []DomainIntel{{Domain: "b.example", DMARCEmails: []string{"sec@shared.example"}, Nameservers: []string{"ns1.shared-ops.example", "ada.ns.cloudflare.com"}}},
		},
		{
			TargetIP:     "198.51.100.3",
			BGP:          ASNInfo{ASN: "AS64503"},
			BurstBuckets: []string{"2026-12-21T13:48"},
			InternetDB:   &InternetDBSummary{Ports: []int{22, 80, 443}},
		},
	}

	clusters := ClusterTraces(reports)
	found := map[string]bool{}
	for _, c := range clusters {
		if c.AnchorType == "temporal_burst" && c.Anchor == "2026-12-21t14:00" {
			t.Fatalf("2-ASN temporal burst must be suppressed: %+v", c)
		}
		if c.AnchorType == "custom_ns" && strings.Contains(c.Anchor, "cloudflare") {
			t.Fatalf("generic cloudflare NS must not cluster: %+v", c)
		}
		if c.CrossASN {
			found[c.AnchorType+":"+c.Anchor] = true
		}
	}
	for _, want := range []string{
		"port_tuple:1180",
		"temporal_burst:2026-12-21t13:48",
		"dmarc_email:sec@shared.example",
		"custom_ns:ns1.shared-ops.example",
	} {
		if !found[want] {
			t.Fatalf("missing expected cross-ASN cluster %q in %+v", want, clusters)
		}
	}
}

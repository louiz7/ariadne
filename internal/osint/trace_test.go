package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestTracerRejectsPrivateAndLoopbackIPs(t *testing.T) {
	tr := NewTracer()
	for _, bad := range []string{"127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1"} {
		if _, err := tr.Trace(context.Background(), bad, TraceOptions{}); err == nil {
			t.Fatalf("expected non-global IP %q to be rejected", bad)
		}
	}
}

func TestTracerEthicsGateStopsDeepPivotOnResidentialIP(t *testing.T) {
	idbHit := false
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-1","name":"MEGA-CABLE-MX","country":"MX","entities":[{"vcardArray":["vcard",[["fn",{},"text","Mega Cable, S.A. de C.V."],["email",{},"text","abuse@megacable.example"]]]}]}`))
	}))
	defer rdapSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idbHit = true
		_, _ = w.Write([]byte(`{"ports":[80],"hostnames":[]}`))
	}))
	defer idbSrv.Close()

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"prefix":"177.225.0.0/16","asns":["13999"]}}`))
	}))
	defer ripeSrv.Close()

	tr := NewTracer()
	tr.rdapBase = rdapSrv.URL + "/"
	tr.ripeBase = ripeSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.bgp.cache["177.225.88.72"] = ASNInfo{ASN: "AS13999", Country: "MX", OrgName: "Mega Cable, S.A. de C.V.", NetworkClass: "residential_isp"}

	rep, err := tr.Trace(context.Background(), "177.225.88.72", TraceOptions{})
	if err != nil {
		t.Fatalf("trace residential: %v", err)
	}
	if rep.Role != "residential_exit" || rep.DeepPivotSkipped != "residential_or_mobile_ethics_gate" {
		t.Fatalf("expected residential ethics gate stop, got role=%q skipped=%q", rep.Role, rep.DeepPivotSkipped)
	}
	if idbHit {
		t.Fatal("InternetDB must NOT be queried for residential IPs when ethics gate is active")
	}
}

func TestTracerPivotsDatacenterIPThroughInternetDBAndCrtSh(t *testing.T) {
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-DC","name":"HOSTING-EU","country":"NL","events":[{"eventAction":"registration","eventDate":"2023-05-01T00:00:00Z"}],"entities":[{"vcardArray":["vcard",[["fn",{},"text","Example Hosting B.V."],["email",{},"text","abuse@hosting.example"]]]}]}`))
	}))
	defer rdapSrv.Close()

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "abuse") {
			_, _ = w.Write([]byte(`{"data":{"abuse_contacts":["noc@hosting.example"]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["64512"]}}`))
	}))
	defer ripeSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ports":[22,3128,8080],"hostnames":["gw-01.scraper-ops.example","node.leaseweb.net"],"cpes":["cpe:/a:squid-cache:squid"],"tags":["proxy"],"vulns":[]}`))
	}))
	defer idbSrv.Close()

	crtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"name_value":"panel.scraper-ops.example\napi.scraper-ops.example"},{"name_value":"*.gw.scraper-ops.example"}]`))
	}))
	defer crtSrv.Close()

	tr := NewTracer()
	tr.rdapBase = rdapSrv.URL + "/"
	tr.ripeBase = ripeSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.crtshBase = crtSrv.URL + "/"
	tr.rdnsLookup = func(ctx context.Context, ip string) ([]string, error) {
		return []string{"gw-01.scraper-ops.example."}, nil
	}
	tr.forwardDNSLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "gw-01.scraper-ops.example" {
			return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
		}
		return nil, nil
	}
	tr.bgp.cache["198.51.100.10"] = ASNInfo{ASN: "AS64512", Country: "DE", OrgName: "Example Hosting B.V.", NetworkClass: "datacenter"}

	rep, err := tr.Trace(context.Background(), "198.51.100.10", TraceOptions{})
	if err != nil {
		t.Fatalf("trace datacenter: %v", err)
	}
	if rep.Role != "proxy_gateway_candidate" {
		t.Fatalf("expected proxy_gateway_candidate, got %q", rep.Role)
	}
	// RDAP country NL vs BGP country DE -> geo_drift detected
	foundGeoDrift := false
	for _, a := range rep.Anomalies {
		if a == "geo_drift" {
			foundGeoDrift = true
		}
	}
	if !foundGeoDrift {
		t.Fatalf("expected geo_drift anomaly, got %v", rep.Anomalies)
	}
	// Generic leaseweb.net must be filtered out; scraper-ops.example verified live and pivoted on crt.sh
	if len(rep.OperatorDomains) != 1 || rep.OperatorDomains[0] != "scraper-ops.example" {
		t.Fatalf("unexpected operator domains: %v", rep.OperatorDomains)
	}
	if len(rep.VerifiedDomains) != 1 || rep.VerifiedDomains[0] != "scraper-ops.example" {
		t.Fatalf("unexpected verified domains: %v", rep.VerifiedDomains)
	}
	if len(rep.HostnameChecks) != 1 || !rep.HostnameChecks[0].LiveMatch {
		t.Fatalf("expected live forward DNS match, got %+v", rep.HostnameChecks)
	}
	if len(rep.CTSubdomains) != 3 {
		t.Fatalf("expected 3 CT subdomains, got %v", rep.CTSubdomains)
	}
	if rep.RIPEAbuseEmail != "noc@hosting.example" {
		t.Fatalf("expected RIPE abuse email noc@hosting.example, got %q", rep.RIPEAbuseEmail)
	}
}

func TestTracerFlagsFreemailAbuseMultiCountryAndCrossASNClusters(t *testing.T) {
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-BP","name":"BULLET-HOST-AD","country":"AD","entities":[{"vcardArray":["vcard",[["fn",{},"text","ABUSE DEP"],["email",{},"text","bulletabuse@gmail.com"]]]}]}`))
	}))
	defer rdapSrv.Close()

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "abuse") {
			_, _ = w.Write([]byte(`{"data":{"abuse_contacts":["bulletabuse@gmail.com"]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["64513"]}}`))
	}))
	defer ripeSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer idbSrv.Close()

	tr := NewTracer()
	tr.rdapBase = rdapSrv.URL + "/"
	tr.ripeBase = ripeSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.rdnsLookup = nil
	tr.bgp.cache["198.51.100.50"] = ASNInfo{ASN: "AS64513", Country: "BG", OrgName: "DMZHOST - EXAMPLE SRV LIMITED, GB", NetworkClass: "datacenter"}

	rep, err := tr.Trace(context.Background(), "198.51.100.50", TraceOptions{SkipCT: true})
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	want := map[string]bool{"multi_country_arbitrage": false, "freemail_abuse_contact": false}
	for _, a := range rep.Anomalies {
		if _, ok := want[a]; ok {
			want[a] = true
		}
	}
	for k, ok := range want {
		if !ok {
			t.Fatalf("missing expected anomaly %q in %v", k, rep.Anomalies)
		}
	}

	// Cross-ASN clustering: two distinct ASNs sharing CLOUD-NETWORK-* RDAP netname prefix
	clusters := ClusterTraces([]TraceReport{
		{TargetIP: "198.51.100.1", BGP: ASNInfo{ASN: "AS64501"}, RDAP: &RDAPSummary{Name: "CLOUD-NETWORK-DE", AbuseEmails: []string{"abuse@ops.example"}}},
		{TargetIP: "203.0.113.2", BGP: ASNInfo{ASN: "AS64502"}, RDAP: &RDAPSummary{Name: "CLOUD-NETWORK-US", AbuseEmails: []string{"abuse@ops.example"}}},
	})
	foundCross := false
	for _, c := range clusters {
		if c.CrossASN && c.AnchorType == "rdap_netname_prefix" && c.Anchor == "cloud-network" {
			foundCross = true
		}
	}
	if !foundCross {
		t.Fatalf("expected cross-ASN rdap_netname_prefix cluster, got %+v", clusters)
	}
}

func TestTracerDetectsStaleDNSIPReuse(t *testing.T) {
	crtHit := false
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-GCP","name":"GOOGL-2","country":"US"}`))
	}))
	defer rdapSrv.Close()

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["64514"]}}`))
	}))
	defer ripeSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ports":[443],"hostnames":["old-app.former-tenant.example","10.100.51.198.bc.googleusercontent.com"],"tags":["cloud"]}`))
	}))
	defer idbSrv.Close()

	crtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		crtHit = true
		_, _ = w.Write([]byte(`[]`))
	}))
	defer crtSrv.Close()

	tr := NewTracer()
	tr.rdapBase = rdapSrv.URL + "/"
	tr.ripeBase = ripeSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.crtshBase = crtSrv.URL + "/"
	tr.rdnsLookup = nil
	tr.forwardDNSLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		// Former tenant moved to a different IP -> cloud IP reuse
		return []netip.Addr{netip.MustParseAddr("203.0.113.99")}, nil
	}
	tr.bgp.cache["198.51.100.10"] = ASNInfo{ASN: "AS64514", Country: "US", OrgName: "Example Cloud LLC, US", NetworkClass: "datacenter"}

	rep, err := tr.Trace(context.Background(), "198.51.100.10", TraceOptions{})
	if err != nil {
		t.Fatalf("trace stale dns: %v", err)
	}
	if len(rep.VerifiedDomains) != 0 {
		t.Fatalf("expected no verified domains on IP reuse, got %v", rep.VerifiedDomains)
	}
	if len(rep.HostnameChecks) != 1 || rep.HostnameChecks[0].LiveMatch {
		t.Fatalf("expected stale hostname check, got %+v", rep.HostnameChecks)
	}
	if crtHit {
		t.Fatal("crt.sh should not pivot on stale IP-reuse domains")
	}
	if rep.Role != "datacenter_host" {
		t.Fatalf("expected role datacenter_host on stale DNS, got %q", rep.Role)
	}
	foundStale := false
	for _, a := range rep.Anomalies {
		if a == "stale_dns_ip_reuse" {
			foundStale = true
		}
	}
	if !foundStale {
		t.Fatalf("expected stale_dns_ip_reuse anomaly, got %v", rep.Anomalies)
	}

	// Ensure ClusterTraces does not falsely cluster on stale unverified domains
	clusters := ClusterTraces([]TraceReport{
		rep,
		{
			TargetIP:        "198.51.100.11",
			BGP:             ASNInfo{ASN: "AS64515"},
			OperatorDomains: []string{"former-tenant.example"},
			HostnameChecks:  []HostnameVerification{{Hostname: "old-app.former-tenant.example", LiveMatch: false}},
		},
	})
	for _, c := range clusters {
		if c.AnchorType == "operator_domain" {
			t.Fatalf("stale unverified domain must not form an operator_domain cluster: %+v", c)
		}
	}
}

func TestTracerDetectsNewBulletproofCompromisedAndCrossASNSignals(t *testing.T) {
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-NEW","name":"FRESH-HOST","country":"GB","events":[{"eventAction":"registration","eventDate":"2026-06-01T00:00:00Z"}],"entities":[{"vcardArray":["vcard",[["fn",{},"text","BestDC"],["email",{},"text","abuse@atomicmail.io"],["email",{},"text","report@abuseradar.com"]]]}]}`))
	}))
	defer rdapSrv.Close()

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "abuse"):
			_, _ = w.Write([]byte(`{"data":{"abuse_contacts":["abuse@atomicmail.io"]}}`))
		case strings.Contains(r.URL.Path, "announced-prefixes"):
			_, _ = w.Write([]byte(`{"data":{"prefixes":[{"prefix":"198.51.100.0/24"}]}}`))
		case strings.Contains(r.URL.Path, "asn-neighbours"):
			_, _ = w.Write([]byte(`{"data":{"neighbours":[{"asn":202425,"type":"left","power":50}]}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["64520"]}}`))
		}
	}))
	defer ripeSrv.Close()

	pdbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer pdbSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ports":[22,80,443,5432],"hostnames":["shop.example-victim.de"],"tags":[],"vulns":["CVE-2024-0001","CVE-2024-0002","CVE-2024-0003"]}`))
	}))
	defer idbSrv.Close()

	tr := NewTracer()
	tr.rdapBase = rdapSrv.URL + "/"
	tr.ripeBase = ripeSrv.URL + "/"
	tr.peeringDBBase = pdbSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.gleifBase = pdbSrv.URL + "/"
	tr.rdnsLookup = nil
	tr.forwardDNSLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.20")}, nil
	}
	tr.bgp.cache["198.51.100.20"] = ASNInfo{ASN: "AS64520", Country: "GB", OrgName: "Example Mini Host Ltd, GB", NetworkClass: "datacenter"}

	rep, err := tr.Trace(context.Background(), "198.51.100.20", TraceOptions{SkipCT: true, CampaignSig: "vite-rce-a1"})
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	got := make(map[string]bool)
	for _, a := range rep.Anomalies {
		got[a] = true
	}
	for _, want := range []string{
		"freemail_abuse_contact",
		"abuse_proxy_service",
		"fresh_rdap_prefix",
		"peeringdb_absent",
		"tiny_isolated_asn",
		"compromised_host_candidate",
	} {
		if !got[want] {
			t.Fatalf("expected anomaly %q in %v", want, rep.Anomalies)
		}
	}

	// Commercial VPN abuse contact overrides residential_isp before ethics gate
	vpnRipe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "abuse") {
			_, _ = w.Write([]byte(`{"data":{"abuse_contacts":["abuse@privadovpn.com"]}}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["34343"]}}`))
	}))
	defer vpnRipe.Close()
	vpnTr := NewTracer()
	vpnTr.rdapBase = pdbSrv.URL + "/"
	vpnTr.ripeBase = vpnRipe.URL + "/"
	vpnTr.internetDBURL = pdbSrv.URL + "/"
	vpnTr.peeringDBBase = pdbSrv.URL + "/"
	vpnTr.gleifBase = pdbSrv.URL + "/"
	vpnTr.rdnsLookup = nil
	vpnTr.bgp.cache["198.51.100.99"] = ASNInfo{ASN: "AS34343", Country: "NL", OrgName: "Eweka Internet Services B.V., NL", NetworkClass: "residential_isp"}
	vpnRep, err := vpnTr.Trace(context.Background(), "198.51.100.99", TraceOptions{SkipCT: true})
	if err != nil {
		t.Fatalf("trace vpn: %v", err)
	}
	if vpnRep.DeepPivotSkipped != "" || vpnRep.BGP.NetworkClass != "datacenter" {
		t.Fatalf("expected commercial VPN override to bypass residential gate, got class=%q skipped=%q", vpnRep.BGP.NetworkClass, vpnRep.DeepPivotSkipped)
	}

	// Cross-ASN shared_upstream (non-Tier1 only) and behavioral_campaign clustering
	clusters := ClusterTraces([]TraceReport{
		{
			TargetIP:     "198.51.100.1",
			BGP:          ASNInfo{ASN: "AS216014"},
			CampaignSig:  "wp-ai-scan-01",
			ASNFootprint: &ASNFootprint{Upstreams: []UpstreamASN{{ASN: "AS174", OrgName: "Cogent"}, {ASN: "AS202425", OrgName: "IP Volume inc, SC"}}},
		},
		{
			TargetIP:     "203.0.113.2",
			BGP:          ASNInfo{ASN: "AS218785"},
			CampaignSig:  "wp-ai-scan-01",
			ASNFootprint: &ASNFootprint{Upstreams: []UpstreamASN{{ASN: "AS174", OrgName: "Cogent"}, {ASN: "AS202425", OrgName: "IP Volume inc, SC"}}},
		},
	})
	foundUpstream, foundCampaign := false, false
	for _, c := range clusters {
		if c.AnchorType == "shared_upstream" {
			if strings.Contains(c.Anchor, "as174") {
				t.Fatalf("Tier-1 AS174 must not form a shared_upstream cluster: %+v", c)
			}
			if c.CrossASN && strings.Contains(c.Anchor, "as202425") {
				foundUpstream = true
			}
		}
		if c.AnchorType == "behavioral_campaign" && c.CrossASN && c.Anchor == "wp-ai-scan-01" {
			foundCampaign = true
		}
	}
	if !foundUpstream || !foundCampaign {
		t.Fatalf("expected both cross-ASN shared_upstream and behavioral_campaign clusters, got %+v", clusters)
	}
}

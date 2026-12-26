package osint

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExtractCorporateCandidatesAndMatching(t *testing.T) {
	cands := extractCorporateCandidates("DMZHOST - TECHOFF SRV LIMITED, GB", "ABUSE DEP")
	if len(cands) != 1 || cands[0] != "TECHOFF SRV LIMITED" {
		t.Fatalf("unexpected candidates: %v", cands)
	}
	cands2 := extractCorporateCandidates("SCALAXY-AS - Scalaxy B.V., LV", "3NT SOLUTIONS LLP")
	if len(cands2) != 2 || cands2[0] != "3NT SOLUTIONS LLP" || cands2[1] != "Scalaxy B.V." {
		t.Fatalf("unexpected candidates2: %v", cands2)
	}
	if !entityNameMatches("Leaseweb Deutschland GmbH", "LeaseWeb Deutschland GmbH") {
		t.Fatal("expected Leaseweb match")
	}
	if entityNameMatches("3NT SOLUTIONS LLP", "Completely Unrelated Solutions Ltd") {
		t.Fatal("unexpected false positive match")
	}
	if entityNameMatches("Microsoft Corporation", "MICROSOFT CORPORATION SAVINGS PLUS 401(K) PLAN") {
		t.Fatal("expected pension/401k subsidiary to be rejected")
	}
	if entityNameMatches("Google LLC", "GOOGLE ENERGY LLC") {
		t.Fatal("expected noisy energy subsidiary to be rejected")
	}
	if !isFreemailAddress("bucklog@tuta.com") || !isFreemailAddress("ops@pm.me") {
		t.Fatal("expected tuta.com and pm.me to be flagged as freemail")
	}
}

func TestTracerEnrichesUpstreamsPeeringDBGLEIFAndUKCompaniesHouse(t *testing.T) {
	t.Setenv("ARIADNE_COMPANIES_HOUSE_API_KEY", "test-only-key")

	ripeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "announced-prefixes"):
			_, _ = w.Write([]byte(`{"data":{"prefixes":[{"prefix":"198.51.100.0/24"},{"prefix":"203.0.113.0/24"}]}}`))
		case strings.Contains(r.URL.Path, "asn-neighbours"):
			_, _ = w.Write([]byte(`{"data":{"neighbour_counts":{"right":0},"neighbours":[{"asn":57717,"type":"left","power":282},{"asn":4809,"type":"left","power":9}]}}`))
		case strings.Contains(r.URL.Path, "abuse"):
			_, _ = w.Write([]byte(`{"data":{"abuse_contacts":["ops@gmail.com"]}}`))
		default:
			_, _ = w.Write([]byte(`{"data":{"prefix":"198.51.100.0/24","asns":["48090"]}}`))
		}
	}))
	defer ripeSrv.Close()

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"handle":"NET-1","name":"DMZHOST","country":"AD","entities":[{"vcardArray":["vcard",[["fn",{},"text","ABUSE DEP"],["email",{},"text","ops@gmail.com"]]]}]}`))
	}))
	defer rdapSrv.Close()

	pdbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"name":"Example Net","website":"https://example.net","info_type":"NSP","policy_general":"Open"}]}`))
	}))
	defer pdbSrv.Close()

	gleifSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"894500TESTLEI0000001","attributes":{"entity":{"legalName":{"name":"TECHOFF SRV LIMITED"},"jurisdiction":"GB","status":"ACTIVE","registeredAs":"12345678","legalAddress":{"city":"London","country":"GB"}}}}]}`))
	}))
	defer gleifSrv.Close()

	chSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, _, ok := r.BasicAuth()
		if !ok || user != "test-only-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case strings.Contains(r.URL.Path, "/officers"):
			_, _ = w.Write([]byte(`{"items":[{"name":"DOE, Jane","officer_role":"director"}]}`))
		case strings.Contains(r.URL.Path, "/persons-with-significant-control"):
			_, _ = w.Write([]byte(`{"items":[{"name":"Ms Jane Doe"}]}`))
		default:
			_, _ = w.Write([]byte(`{"items":[{"company_number":"12345678","title":"TECHOFF SRV LIMITED","company_status":"active","date_of_creation":"2020-01-15","address_snippet":"London, UK"}]}`))
		}
	}))
	defer chSrv.Close()

	idbSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer idbSrv.Close()

	tr := NewTracer()
	tr.ripeBase = ripeSrv.URL + "/"
	tr.rdapBase = rdapSrv.URL + "/"
	tr.peeringDBBase = pdbSrv.URL + "/"
	tr.gleifBase = gleifSrv.URL + "/"
	tr.companiesHouseBase = chSrv.URL + "/"
	tr.internetDBURL = idbSrv.URL + "/"
	tr.rdnsLookup = nil
	tr.bgp.cache["198.51.100.12"] = ASNInfo{ASN: "AS48090", Country: "BG", OrgName: "DMZHOST - TECHOFF SRV LIMITED, GB", NetworkClass: "datacenter"}
	tr.bgp.orgCache["AS57717"] = "UPSTREAM-TRANSIT-A, NL"
	tr.bgp.orgCache["AS4809"] = "UPSTREAM-TRANSIT-B, CN"

	rep, err := tr.Trace(context.Background(), "198.51.100.12", TraceOptions{SkipCT: true})
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	if rep.ASNFootprint == nil || rep.ASNFootprint.AnnouncedPrefixCount != 2 || len(rep.ASNFootprint.Upstreams) != 2 {
		t.Fatalf("unexpected ASN footprint: %+v", rep.ASNFootprint)
	}
	if rep.ASNFootprint.Upstreams[0].ASN != "AS57717" || rep.ASNFootprint.Upstreams[0].OrgName != "UPSTREAM-TRANSIT-A, NL" {
		t.Fatalf("unexpected top upstream: %+v", rep.ASNFootprint.Upstreams[0])
	}
	if rep.PeeringDB == nil || rep.PeeringDB.Website != "https://example.net" {
		t.Fatalf("unexpected PeeringDB: %+v", rep.PeeringDB)
	}
	if len(rep.CorporateEntities) != 2 {
		t.Fatalf("expected 2 corporate entities (GLEIF + UK CH), got %+v", rep.CorporateEntities)
	}
	foundCH := false
	for _, ce := range rep.CorporateEntities {
		if ce.Source == "uk_companies_house" && len(ce.Officers) == 1 && len(ce.PSCs) == 1 {
			foundCH = true
		}
	}
	if !foundCH {
		t.Fatalf("expected UK Companies House entity with officer & PSC, got %+v", rep.CorporateEntities)
	}
	foundTiny := false
	for _, a := range rep.Anomalies {
		if a == "tiny_isolated_asn" {
			foundTiny = true
		}
	}
	if !foundTiny {
		t.Fatalf("expected tiny_isolated_asn anomaly, got %v", rep.Anomalies)
	}
}

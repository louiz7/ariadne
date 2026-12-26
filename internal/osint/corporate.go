package osint

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
)

// UpstreamASN represents a BGP transit provider (RIPEstat "left" neighbour) supplying connectivity to an ASN.
type UpstreamASN struct {
	ASN     string `json:"asn"`
	OrgName string `json:"org_name,omitempty"`
	Power   int    `json:"power,omitempty"`
}

// ASNFootprint summarizes an ASN's announced prefixes and upstream transit providers.
type ASNFootprint struct {
	AnnouncedPrefixCount int           `json:"announced_prefix_count"`
	SamplePrefixes       []string      `json:"sample_prefixes,omitempty"`
	Upstreams            []UpstreamASN `json:"upstreams,omitempty"`
	DownstreamCount      int           `json:"downstream_count,omitempty"`
}

// PeeringDBInfo holds official network metadata from the public PeeringDB registry.
type PeeringDBInfo struct {
	Name          string `json:"name,omitempty"`
	Website       string `json:"website,omitempty"`
	InfoType      string `json:"info_type,omitempty"`
	PolicyGeneral string `json:"policy_general,omitempty"`
}

// CorporateEntity holds legal entity attribution from public corporate registries (GLEIF LEI / UK Companies House).
type CorporateEntity struct {
	Source          string   `json:"source"` // gleif | uk_companies_house
	LegalName       string   `json:"legal_name"`
	RegistrationID  string   `json:"registration_id,omitempty"` // e.g. HRB 89607 or UK company number
	LEI             string   `json:"lei,omitempty"`
	Jurisdiction    string   `json:"jurisdiction,omitempty"`
	Status          string   `json:"status,omitempty"`
	RegisteredCity  string   `json:"registered_city,omitempty"`
	IncorporatedOn  string   `json:"incorporated_on,omitempty"`
	Officers        []string `json:"officers,omitempty"` // active public registry officers/directors
	PSCs            []string `json:"pscs,omitempty"`     // active UK Persons with Significant Control
	PublicRecordURL string   `json:"public_record_url,omitempty"`
}

func (t *Tracer) fetchASNFootprint(ctx context.Context, asn string) (*ASNFootprint, error) {
	num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
	if !isAllDigits(num) {
		return nil, fmt.Errorf("invalid ASN %q", asn)
	}
	t.cacheMu.Lock()
	if cached, ok := t.footprintCache[num]; ok {
		t.cacheMu.Unlock()
		return cached, nil
	}
	t.cacheMu.Unlock()

	fp := &ASNFootprint{}

	// 1. Announced prefixes
	var prefResp struct {
		Data struct {
			Prefixes []struct {
				Prefix string `json:"prefix"`
			} `json:"prefixes"`
		} `json:"data"`
	}
	uPref := t.ripeBase + "announced-prefixes/data.json?resource=AS" + num
	if err := t.fetchJSON(ctx, uPref, &prefResp); err == nil {
		fp.AnnouncedPrefixCount = len(prefResp.Data.Prefixes)
		for i, p := range prefResp.Data.Prefixes {
			if i >= 10 {
				break
			}
			if p.Prefix != "" {
				fp.SamplePrefixes = append(fp.SamplePrefixes, p.Prefix)
			}
		}
	}

	// 2. Upstream transit providers (RIPEstat "left" neighbours)
	var neighResp struct {
		Data struct {
			NeighbourCounts struct {
				Right int `json:"right"`
			} `json:"neighbour_counts"`
			Neighbours []struct {
				ASN   int    `json:"asn"`
				Type  string `json:"type"`
				Power int    `json:"power"`
			} `json:"neighbours"`
		} `json:"data"`
	}
	uNeigh := t.ripeBase + "asn-neighbours/data.json?resource=AS" + num
	if err := t.fetchJSON(ctx, uNeigh, &neighResp); err == nil {
		fp.DownstreamCount = neighResp.Data.NeighbourCounts.Right
		var ups []UpstreamASN
		for _, n := range neighResp.Data.Neighbours {
			if n.Type == "left" && n.ASN > 0 {
				ups = append(ups, UpstreamASN{
					ASN:   fmt.Sprintf("AS%d", n.ASN),
					Power: n.Power,
				})
			}
		}
		sort.Slice(ups, func(i, j int) bool {
			if ups[i].Power != ups[j].Power {
				return ups[i].Power > ups[j].Power
			}
			return ups[i].ASN < ups[j].ASN
		})
		if len(ups) > 5 {
			ups = ups[:5]
		}
		for i := range ups {
			ups[i].OrgName = t.bgp.lookupOrg(ctx, ups[i].ASN)
		}
		fp.Upstreams = ups
	}

	if fp.AnnouncedPrefixCount == 0 && len(fp.Upstreams) == 0 {
		return nil, fmt.Errorf("no ASN footprint data for AS%s", num)
	}
	t.cacheMu.Lock()
	t.footprintCache[num] = fp
	t.cacheMu.Unlock()
	return fp, nil
}

func (t *Tracer) fetchPeeringDB(ctx context.Context, asn string) (*PeeringDBInfo, error) {
	num := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(asn)), "AS")
	if !isAllDigits(num) {
		return nil, fmt.Errorf("invalid ASN %q", asn)
	}
	t.cacheMu.Lock()
	if cached, ok := t.peeringCache[num]; ok {
		t.cacheMu.Unlock()
		return cached, nil
	}
	t.cacheMu.Unlock()

	var body struct {
		Data []struct {
			Name          string `json:"name"`
			Website       string `json:"website"`
			InfoType      string `json:"info_type"`
			PolicyGeneral string `json:"policy_general"`
		} `json:"data"`
	}
	if err := t.fetchJSON(ctx, t.peeringDBBase+"net?asn="+num, &body); err != nil {
		return nil, err
	}
	if len(body.Data) == 0 {
		t.cacheMu.Lock()
		t.peeringCache[num] = nil
		t.cacheMu.Unlock()
		return nil, nil
	}
	d := body.Data[0]
	info := &PeeringDBInfo{
		Name:          strings.TrimSpace(d.Name),
		Website:       strings.TrimSpace(d.Website),
		InfoType:      strings.TrimSpace(d.InfoType),
		PolicyGeneral: strings.TrimSpace(d.PolicyGeneral),
	}
	t.cacheMu.Lock()
	t.peeringCache[num] = info
	t.cacheMu.Unlock()
	return info, nil
}

func (t *Tracer) fetchGLEIF(ctx context.Context, companyName string) ([]CorporateEntity, error) {
	q := strings.TrimSpace(companyName)
	if len(q) < 3 {
		return nil, nil
	}
	cacheKey := strings.ToLower(q)
	t.cacheMu.Lock()
	if cached, ok := t.gleifCache[cacheKey]; ok {
		t.cacheMu.Unlock()
		return cached, nil
	}
	t.cacheMu.Unlock()
	var body struct {
		Data []struct {
			ID         string `json:"id"`
			Attributes struct {
				Entity struct {
					LegalName struct {
						Name string `json:"name"`
					} `json:"legalName"`
					Jurisdiction string `json:"jurisdiction"`
					Status       string `json:"status"`
					RegisteredAs string `json:"registeredAs"`
					LegalAddress struct {
						City    string `json:"city"`
						Country string `json:"country"`
					} `json:"legalAddress"`
				} `json:"entity"`
			} `json:"attributes"`
		} `json:"data"`
	}
	u := t.gleifBase + "lei-records?filter%5Bfulltext%5D=" + url.QueryEscape(q) + "&page%5Bsize%5D=8"
	if err := t.fetchJSON(ctx, u, &body); err != nil {
		return nil, err
	}
	var out []CorporateEntity
	for _, item := range body.Data {
		name := strings.TrimSpace(item.Attributes.Entity.LegalName.Name)
		if name == "" || !entityNameMatches(q, name) {
			continue
		}
		out = append(out, CorporateEntity{
			Source:          "gleif",
			LegalName:       name,
			LEI:             item.ID,
			RegistrationID:  strings.TrimSpace(item.Attributes.Entity.RegisteredAs),
			Jurisdiction:    strings.TrimSpace(item.Attributes.Entity.Jurisdiction),
			Status:          strings.TrimSpace(item.Attributes.Entity.Status),
			RegisteredCity:  strings.TrimSpace(item.Attributes.Entity.LegalAddress.City),
			PublicRecordURL: "https://search.gleif.org/#/record/" + url.PathEscape(item.ID),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		// Prefer shortest exact legal-name match over subsidiary variants
		return len(out[i].LegalName) < len(out[j].LegalName)
	})
	if len(out) > 2 {
		out = out[:2]
	}
	t.cacheMu.Lock()
	t.gleifCache[cacheKey] = out
	t.cacheMu.Unlock()
	return out, nil
}

// fetchUKCompaniesHouse queries the official UK Companies House REST API when ARIADNE_COMPANIES_HOUSE_API_KEY
// is present in the environment. Never logs or exposes the key.
func (t *Tracer) fetchUKCompaniesHouse(ctx context.Context, companyName string) (*CorporateEntity, error) {
	apiKey := strings.TrimSpace(os.Getenv("ARIADNE_COMPANIES_HOUSE_API_KEY"))
	if apiKey == "" || len(strings.TrimSpace(companyName)) < 3 {
		return nil, nil
	}

	var searchResp struct {
		Items []struct {
			CompanyNumber string `json:"company_number"`
			Title         string `json:"title"`
			CompanyStatus string `json:"company_status"`
			DateOfCreation string `json:"date_of_creation"`
			AddressSnippet string `json:"address_snippet"`
		} `json:"items"`
	}
	uSearch := t.companiesHouseBase + "search/companies?q=" + url.QueryEscape(companyName) + "&items_per_page=3"
	if err := t.fetchJSONBasicAuth(ctx, uSearch, apiKey, &searchResp); err != nil {
		return nil, err
	}
	for _, item := range searchResp.Items {
		if !entityNameMatches(companyName, item.Title) {
			continue
		}
		ent := &CorporateEntity{
			Source:          "uk_companies_house",
			LegalName:       strings.TrimSpace(item.Title),
			RegistrationID:  strings.TrimSpace(item.CompanyNumber),
			Jurisdiction:    "GB",
			Status:          strings.TrimSpace(item.CompanyStatus),
			RegisteredCity:  strings.TrimSpace(item.AddressSnippet),
			IncorporatedOn:  strings.TrimSpace(item.DateOfCreation),
			PublicRecordURL: "https://find-and-update.company-information.service.gov.uk/company/" + url.PathEscape(item.CompanyNumber),
		}
		// Fetch active public officers/directors
		var offResp struct {
			Items []struct {
				Name        string `json:"name"`
				OfficerRole string `json:"officer_role"`
				ResignedOn  string `json:"resigned_on"`
			} `json:"items"`
		}
		uOff := t.companiesHouseBase + "company/" + url.PathEscape(item.CompanyNumber) + "/officers"
		if err := t.fetchJSONBasicAuth(ctx, uOff, apiKey, &offResp); err == nil {
			for _, o := range offResp.Items {
				if o.ResignedOn == "" && strings.TrimSpace(o.Name) != "" {
					ent.Officers = append(ent.Officers, fmt.Sprintf("%s (%s)", strings.TrimSpace(o.Name), o.OfficerRole))
				}
			}
		}
		// Fetch active Persons with Significant Control (PSCs)
		var pscResp struct {
			Items []struct {
				Name     string `json:"name"`
				CeasedOn string `json:"ceased_on"`
			} `json:"items"`
		}
		uPSC := t.companiesHouseBase + "company/" + url.PathEscape(item.CompanyNumber) + "/persons-with-significant-control"
		if err := t.fetchJSONBasicAuth(ctx, uPSC, apiKey, &pscResp); err == nil {
			for _, p := range pscResp.Items {
				if p.CeasedOn == "" && strings.TrimSpace(p.Name) != "" {
					ent.PSCs = append(ent.PSCs, strings.TrimSpace(p.Name))
				}
			}
		}
		return ent, nil
	}
	return nil, nil
}

func (t *Tracer) fetchJSONBasicAuth(ctx context.Context, targetURL, username string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(username, "")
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
	return json.NewDecoder(io.LimitReader(resp.Body, maxUpstreamBodyBytes)).Decode(out)
}

// extractCorporateCandidates pulls clean legal company names from Team Cymru ASN org strings and RDAP org names,
// filtering out generic placeholders like "ABUSE DEP" or "admin-c".
func extractCorporateCandidates(bgpOrg, rdapOrg string) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		s := strings.TrimSpace(raw)
		if s == "" {
			return
		}
		// Strip Team Cymru "HANDLE - Legal Name, CC" wrapper
		if idx := strings.Index(s, " - "); idx >= 0 {
			s = strings.TrimSpace(s[idx+3:])
		}
		if cc := extractTrailingCountryCode(s); cc != "" {
			if idx := strings.LastIndex(s, ","); idx >= 0 {
				s = strings.TrimSpace(s[:idx])
			}
		}
		ls := strings.ToLower(s)
		if len(s) < 4 || ls == "abuse dep" || ls == "admin-c" || ls == "tech-c" ||
			strings.HasPrefix(ls, "mnt-") || strings.HasPrefix(ls, "org-") ||
			strings.HasPrefix(ls, "role-") {
			return
		}
		if _, ok := seen[ls]; ok {
			return
		}
		seen[ls] = struct{}{}
		out = append(out, s)
	}
	add(rdapOrg)
	add(bgpOrg)
	return out
}

func looksLikeUKCompany(name, bgpOrg, rdapCountry string) bool {
	u := strings.ToUpper(name)
	if strings.Contains(u, "LLP") || strings.Contains(u, "LIMITED") || strings.HasSuffix(u, " LTD") {
		if strings.EqualFold(rdapCountry, "GB") || extractTrailingCountryCode(bgpOrg) == "GB" || strings.Contains(u, "LLP") {
			return true
		}
	}
	return false
}

// entityNameMatches prevents false-positive fuzzy matches by requiring all significant query tokens
// to match, rejecting unrelated pension/trust/plan subsidiaries, and bounding extra tokens.
func entityNameMatches(query, candidate string) bool {
	qTokens := significantTokens(query)
	if len(qTokens) == 0 {
		return false
	}
	cTokens := significantTokens(candidate)
	if len(cTokens) == 0 || len(cTokens) > len(qTokens)+1 {
		return false
	}
	qSet := make(map[string]struct{}, len(qTokens))
	for _, tok := range qTokens {
		qSet[tok] = struct{}{}
	}
	noisySubsidiary := map[string]bool{
		"savings": true, "pension": true, "plan": true, "trust": true,
		"foundation": true, "fund": true, "401": true, "401k": true,
		"retirement": true, "energy": true, "charitable": true,
	}
	cSet := make(map[string]struct{}, len(cTokens))
	for _, tok := range cTokens {
		if noisySubsidiary[tok] {
			if _, inQ := qSet[tok]; !inQ {
				return false
			}
		}
		cSet[tok] = struct{}{}
	}
	for _, qt := range qTokens {
		if _, ok := cSet[qt]; !ok {
			return false
		}
	}
	return true
}

func significantTokens(s string) []string {
	stop := map[string]bool{
		"ltd": true, "limited": true, "llp": true, "llc": true, "inc": true,
		"corp": true, "corporation": true, "gmbh": true, "bv": true, "nv": true,
		"sa": true, "ag": true, "sarl": true, "ooo": true, "the": true, "and": true,
	}
	var cleaned strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			cleaned.WriteByte(c | 0x20)
		} else {
			cleaned.WriteByte(' ')
		}
	}
	var out []string
	for _, tok := range strings.Fields(cleaned.String()) {
		if len(tok) >= 3 && !stop[tok] {
			out = append(out, tok)
		}
	}
	return out
}

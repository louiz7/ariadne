package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/louiz7/ariadne/internal/osint"
)

func TestParseTargetLinesAndValidation(t *testing.T) {
	raw := `
# comment line
198.51.100.10 c_sig1 2026-12-21T13:48,2026-12-21T13:49 # inline comment
203.0.113.20, 203.0.113.21
198.51.100.10 duplicate-ignored
`
	got := ParseTargetLines(raw)
	if len(got) != 3 {
		t.Fatalf("expected 3 unique targets, got %+v", got)
	}
	if got[0].IP != "198.51.100.10" || got[0].CampaignSig != "c_sig1" || len(got[0].BurstBuckets) != 2 {
		t.Fatalf("unexpected first parsed target: %+v", got[0])
	}

	if !IsValidRunID("run-20261226-180000-deadbeef") {
		t.Fatal("expected valid run ID to pass")
	}
	for _, bad := range []string{"../etc/passwd", "a/b", "run..1", "abc", "bad id"} {
		if IsValidRunID(bad) {
			t.Fatalf("expected invalid run ID %q to be rejected", bad)
		}
	}

	if !IsLoopbackListen("127.0.0.1:8787") || !IsLoopbackListen("localhost:8787") || !IsLoopbackListen("[::1]:8787") {
		t.Fatal("expected loopback addresses to pass")
	}
	if IsLoopbackListen("0.0.0.0:8787") || IsLoopbackListen(":8787") {
		t.Fatal("expected non-loopback bind addresses to be rejected")
	}
}

func TestUIServerHeadersAndAPIs(t *testing.T) {
	st, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("new store: %v", err)
	}
	sample := RunRecord{
		ID:        "run-20261226-180000-abcd1234",
		Name:      "Sample Batch",
		Status:    "done",
		CreatedAt: "2026-12-26T18:00:00Z",
		TotalIPs:  1,
		Completed: 1,
		Reports: []osint.TraceReport{
			{
				TargetIP:        "198.51.100.10",
				Role:            "operator_infra_candidate",
				Confidence:      "medium",
				VerifiedDomains: []string{"ops.example"},
				Anomalies:       []string{"compromised_host_candidate", "geo_drift"},
			},
		},
	}
	if err := st.Save(sample); err != nil {
		t.Fatalf("save: %v", err)
	}

	srv := NewServer(st, osint.NewTracer())

	// 1. Index HTML + strict security headers
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", w.Code)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("missing security headers: %v", w.Header())
	}
	if !bytes.Contains(w.Body.Bytes(), []byte("Ariadne")) {
		t.Fatal("expected embedded UI HTML")
	}

	// 2. List runs
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/runs", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/runs status=%d", w.Code)
	}
	var listResp struct {
		Runs []RunSummary `json:"runs"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil || len(listResp.Runs) != 1 || listResp.Runs[0].CompromisedCount != 1 {
		t.Fatalf("unexpected list response: %s", w.Body.String())
	}

	// 3. Get single run + reject traversal ID
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/runs/"+sample.ID, nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/runs/{id} status=%d", w.Code)
	}

	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/runs/bad..id", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid run id, got %d", w.Code)
	}

	// 4. Reject empty targets on POST /api/runs
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/runs", bytes.NewBufferString(`{"targets":""}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty targets, got %d", w.Code)
	}
}

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestDecoyAPIPoWFlowAndCanaryToken(t *testing.T) {
	canary := "canary_secret_token_0123456789abcdef"
	s := New(Config{
		BasePath:       "/archive",
		EnableDecoyAPI: true,
		PoWDifficulty:  2, // fast for unit tests
		CanaryToken:    canary,
	}, nil)
	h := s.Handler()

	// 1) OpenAPI discovery decoy
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/archive/api/openapi.json", nil))
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte("openapi")) {
		t.Fatalf("expected 200 OpenAPI decoy, got %d %s", w.Code, w.Body.String())
	}

	// 2) Fetch SHA-256 PoW challenge
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/archive/api/auth/challenge", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 PoW challenge, got %d", w.Code)
	}
	var ch PoWChallenge
	if err := json.Unmarshal(w.Body.Bytes(), &ch); err != nil || ch.Difficulty != 2 {
		t.Fatalf("unexpected PoW challenge: %+v err=%v", ch, err)
	}

	// 3) Reject wrong nonce fail-closed
	badBody, _ := json.Marshal(map[string]string{"challenge": ch.Challenge, "nonce": "definitely-wrong"})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/archive/api/auth/token", bytes.NewReader(badBody)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad PoW nonce, got %d", w.Code)
	}

	// 4) Solve difficulty-2 PoW and exchange for synthetic decoy JWT
	solvedNonce := ""
	for i := 0; i < 100000; i++ {
		cand := strconv.Itoa(i)
		if s.VerifyPoWChallenge(ch.Challenge, cand, s.nowFn()) {
			solvedNonce = cand
			break
		}
	}
	if solvedNonce == "" {
		t.Fatal("failed to find difficulty-2 PoW nonce")
	}
	goodBody, _ := json.Marshal(map[string]string{"challenge": ch.Challenge, "nonce": solvedNonce})
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/archive/api/auth/token", bytes.NewReader(goodBody)))
	if w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(`"token"`)) {
		t.Fatalf("expected 200 decoy JWT on valid PoW, got %d %s", w.Code, w.Body.String())
	}

	// 5) Constant-time canary Bearer-token trap
	req := httptest.NewRequest(http.MethodGet, "/archive/api/ledger", nil)
	req.Header.Set("Authorization", "Bearer "+canary)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !bytes.Contains(w.Body.Bytes(), []byte("ip_not_allowlisted")) {
		t.Fatalf("expected 403 canary response, got %d %s", w.Code, w.Body.String())
	}
	if IsCanaryToken("short", "short") {
		t.Fatal("canary tokens shorter than 16 chars must be rejected")
	}
}

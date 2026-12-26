package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	maxConcurrentTarpit = 10
	minCanaryLen        = 16
	defaultPoWDiff      = 4
	maxPoWDiff          = 5
	challengeTTL        = 5 * time.Minute
	decoyJWTTTL         = 10 * time.Minute
)

// PoWChallenge is a stateless HMAC-signed SHA-256 Proof-of-Work challenge for decoy API sinks.
type PoWChallenge struct {
	Challenge    string `json:"challenge"`
	Algorithm    string `json:"algorithm"`
	Difficulty   int    `json:"difficulty"`
	TargetPrefix string `json:"target_prefix"`
	ExpiresAt    string `json:"expires_at"`
	SubmitTo     string `json:"submit_to"`
	Instruction  string `json:"instruction"`
}

func newRandomSecret() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func (s *Sensor) signMAC(purpose, payload string) string {
	mac := hmac.New(sha256.New, s.signingKey)
	mac.Write([]byte("ariadne-decoy:" + purpose + ":" + payload))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

// IssuePoWChallenge generates a bounded stateless SHA-256 PoW challenge.
func (s *Sensor) IssuePoWChallenge(difficulty int, now time.Time) PoWChallenge {
	if difficulty <= 0 {
		difficulty = defaultPoWDiff
	}
	if difficulty > maxPoWDiff {
		difficulty = maxPoWDiff
	}
	exp := now.Add(challengeTTL).UnixMilli()
	var saltBytes [12]byte
	_, _ = rand.Read(saltBytes[:])
	salt := hex.EncodeToString(saltBytes[:])
	body := fmt.Sprintf("v1.%d.%d.%s", exp, difficulty, salt)
	sig := s.signMAC("pow", body)
	ch := body + "." + sig
	prefix := strings.Repeat("0", difficulty)
	submitTo := s.cfg.BasePath + "/api/auth/token"
	return PoWChallenge{
		Challenge:    ch,
		Algorithm:    "SHA-256",
		Difficulty:   difficulty,
		TargetPrefix: prefix,
		ExpiresAt:    time.UnixMilli(exp).UTC().Format(time.RFC3339),
		SubmitTo:     submitTo,
		Instruction:  fmt.Sprintf("Find nonce where hex(sha256(%q + \":\" + nonce)) starts with %q and POST {\"challenge\",\"nonce\"} to %s.", ch, prefix, submitTo),
	}
}

// VerifyPoWChallenge checks signature, expiry, and SHA-256 leading-zero work in constant time.
func (s *Sensor) VerifyPoWChallenge(challenge, nonce string, now time.Time) bool {
	challenge = strings.TrimSpace(challenge)
	nonce = strings.TrimSpace(nonce)
	if len(challenge) < 20 || len(challenge) > 160 || len(nonce) == 0 || len(nonce) > 128 {
		return false
	}
	parts := strings.Split(challenge, ".")
	if len(parts) != 5 || parts[0] != "v1" {
		return false
	}
	expMs, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.UnixMilli() > expMs {
		return false
	}
	diff, err := strconv.Atoi(parts[2])
	if err != nil || diff < 1 || diff > maxPoWDiff {
		return false
	}
	body := strings.Join(parts[:4], ".")
	expectedSig := s.signMAC("pow", body)
	if subtle.ConstantTimeCompare([]byte(parts[4]), []byte(expectedSig)) != 1 {
		return false
	}
	sum := sha256.Sum256([]byte(challenge + ":" + nonce))
	return strings.HasPrefix(hex.EncodeToString(sum[:]), strings.Repeat("0", diff))
}

// IssueDecoyJWT issues a signed synthetic decoy token accepted only by decoy API routes.
func (s *Sensor) IssueDecoyJWT(now time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT","kid":"decoy-v1"}`))
	var subBytes [4]byte
	_, _ = rand.Read(subBytes[:])
	claims, _ := json.Marshal(map[string]any{
		"sub":    "svc_decoy_" + hex.EncodeToString(subBytes[:]),
		"role":   "shadow_auditor",
		"scopes": []string{"audit:preview", "ledger:read"},
		"iat":    now.Unix(),
		"exp":    now.Add(decoyJWTTTL).Unix(),
		"iss":    "ariadne-decoy-edge",
	})
	pay := base64.RawURLEncoding.EncodeToString(claims)
	sig := s.signMAC("jwt", hdr+"."+pay)
	return hdr + "." + pay + "." + sig
}

// IsCanaryToken performs a constant-time SHA-256 comparison against a configured canary Bearer token.
func IsCanaryToken(candidate, expected string) bool {
	expected = strings.TrimSpace(expected)
	candidate = strings.TrimSpace(candidate)
	if len(expected) < minCanaryLen || candidate == "" {
		return false
	}
	a := sha256.Sum256([]byte(candidate))
	b := sha256.Sum256([]byte(expected))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func extractBearer(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

// applyBoundedTarpit introduces a short jittered delay (150-650ms) capped strictly to
// maxConcurrentTarpit process-wide so attackers cannot exhaust server sockets/goroutines.
func (s *Sensor) applyBoundedTarpit(ctx context.Context) {
	if !s.cfg.EnableTarpit || s.tarpitSem == nil {
		return
	}
	select {
	case s.tarpitSem <- struct{}{}:
		defer func() { <-s.tarpitSem }()
	default:
		// Concurrency ceiling reached: fail open immediately to prevent self-DoS.
		return
	}
	var rb [2]byte
	_, _ = rand.Read(rb[:])
	ms := 150 + int(binary.BigEndian.Uint16(rb[:])%501)
	timer := time.NewTimer(time.Duration(ms) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

func (s *Sensor) handleDecoyAPI(w http.ResponseWriter, r *http.Request, now time.Time) (status int, action string, respBytes int) {
	sub := strings.TrimPrefix(r.URL.Path, s.cfg.BasePath+"/api")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")

	switch {
	case sub == "/openapi.json" || sub == "/schema":
		body, _ := json.Marshal(map[string]any{
			"openapi": "3.1.0",
			"info":    map[string]any{"title": "Internal Audit Gateway (Decoy)", "version": "2.0.0"},
			"paths": map[string]any{
				s.cfg.BasePath + "/api/auth/challenge": map[string]any{"get": map[string]any{"summary": "Request SHA-256 attestation challenge"}},
				s.cfg.BasePath + "/api/auth/token":     map[string]any{"post": map[string]any{"summary": "Exchange PoW solution for scoped token"}},
				s.cfg.BasePath + "/api/ledger":         map[string]any{"get": map[string]any{"summary": "Paginated synthetic audit ledger"}},
			},
		})
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(body)
		return http.StatusOK, "decoy_openapi", n

	case sub == "/auth/challenge":
		ch := s.IssuePoWChallenge(s.cfg.PoWDifficulty, now)
		body, _ := json.Marshal(ch)
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(body)
		return http.StatusOK, "decoy_pow_challenge", n

	case sub == "/auth/token" && r.Method == http.MethodPost:
		var req struct {
			Challenge string `json:"challenge"`
			Nonce     string `json:"nonce"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !s.VerifyPoWChallenge(req.Challenge, req.Nonce, now) {
			body := []byte(`{"error":{"code":"invalid_pow_solution","message":"SHA-256 proof-of-work verification failed."}}`)
			w.WriteHeader(http.StatusUnauthorized)
			n, _ := w.Write(body)
			return http.StatusUnauthorized, "decoy_pow_failed", n
		}
		body, _ := json.Marshal(map[string]any{
			"token_type": "Bearer",
			"expires_in": int(decoyJWTTTL.Seconds()),
			"token":      s.IssueDecoyJWT(now),
			"next":       s.cfg.BasePath + "/api/ledger?cursor=p0",
		})
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(body)
		return http.StatusOK, "decoy_pow_solved", n

	default:
		body, _ := json.Marshal(map[string]any{
			"error": map[string]any{
				"code":               "attestation_required",
				"message":            "Internal endpoint requires SHA-256 attestation.",
				"discovery":          s.cfg.BasePath + "/api/openapi.json",
				"challenge_endpoint": s.cfg.BasePath + "/api/auth/challenge",
			},
		})
		w.WriteHeader(http.StatusUnauthorized)
		n, _ := w.Write(body)
		return http.StatusUnauthorized, "decoy_api_401", n
	}
}

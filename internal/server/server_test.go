package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/louiz7/ariadne/internal/labyrinth"
	"github.com/louiz7/ariadne/internal/telemetry"
)

func TestSensorEvictsVerifiedBotsAndTrapsSpoofedBots(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "capture.jsonl")
	logger, err := telemetry.NewLogger(logPath, []byte("unit-test-salt-0000"), false, 1024*1024)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	defer logger.Close()

	s := New(Config{
		BasePath:       "/archive",
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		Labyrinth: labyrinth.Config{
			BallastEnabled: true,
		},
	}, logger)

	// 1. Verified Meta CIDR with clean meta-externalagent UA -> 410 Gone (0 bytes)
	reqMeta := httptest.NewRequest(http.MethodGet, "https://sensor.example/archive/node?d=4", nil)
	reqMeta.RemoteAddr = "127.0.0.1:4444"
	reqMeta.Header.Set("X-Forwarded-For", "57.141.10.14")
	reqMeta.Header.Set("User-Agent", "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)")
	recMeta := httptest.NewRecorder()
	s.Handler().ServeHTTP(recMeta, reqMeta)
	if recMeta.Code != http.StatusGone || recMeta.Body.Len() != 0 {
		t.Fatalf("expected 410 0-byte for verified Meta bot, got %d (%d bytes)", recMeta.Code, recMeta.Body.Len())
	}

	// 2. Spoofed hybrid meta-externalagent from non-Meta IP -> 200 labyrinth + ballast
	reqSpoof := httptest.NewRequest(http.MethodGet, "https://sensor.example/archive/node?d=4", nil)
	reqSpoof.RemoteAddr = "127.0.0.1:4445"
	reqSpoof.Header.Set("X-Forwarded-For", "186.189.90.203")
	reqSpoof.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0) Chrome/159.0.0.0 (compatible; meta-externalagent/1.1)")
	recSpoof := httptest.NewRecorder()
	s.Handler().ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusOK || !strings.Contains(recSpoof.Body.String(), "archive_block_b64=") {
		t.Fatalf("expected 200 with ballast for spoofed bot, got %d (len=%d)", recSpoof.Code, recSpoof.Body.Len())
	}

	// 3. Cross-site GET never receives heavy ballast
	reqXS := httptest.NewRequest(http.MethodGet, "https://sensor.example/archive/node?d=4", nil)
	reqXS.RemoteAddr = "198.51.100.55:1234"
	reqXS.Header.Set("Sec-Fetch-Site", "cross-site")
	recXS := httptest.NewRecorder()
	s.Handler().ServeHTTP(recXS, reqXS)
	if recXS.Code != http.StatusOK || strings.Contains(recXS.Body.String(), "archive_block_b64=") {
		t.Fatalf("cross-site request must not receive heavy ballast (len=%d)", recXS.Body.Len())
	}

	// 4. Untrusted client cannot spoof X-Forwarded-For
	reqXFF := httptest.NewRequest(http.MethodGet, "https://sensor.example/archive/node?d=4", nil)
	reqXFF.RemoteAddr = "198.51.100.99:9000" // NOT in TrustedProxies
	reqXFF.Header.Set("X-Forwarded-For", "57.141.10.14")
	reqXFF.Header.Set("User-Agent", "meta-externalagent/1.1")
	recXFF := httptest.NewRecorder()
	s.Handler().ServeHTTP(recXFF, reqXFF)
	if recXFF.Code != http.StatusOK {
		t.Fatalf("untrusted X-Forwarded-For must be ignored (expected 200 spoofed, got %d)", recXFF.Code)
	}

	_ = logger.Close()
	raw, _ := os.ReadFile(logPath)
	if strings.Contains(string(raw), "186.189.90.203") {
		t.Fatal("raw IP should not be logged when storeRawIP=false")
	}
	if !strings.Contains(string(raw), `"bot_status":"spoofed_bot"`) || !strings.Contains(string(raw), `"bot_status":"verified_bot"`) {
		t.Fatalf("expected both verified_bot and spoofed_bot records in telemetry:\n%s", string(raw))
	}
}

func TestSensorBurstCap(t *testing.T) {
	s := New(Config{
		BasePath:         "/archive",
		BurstPerIPPerMin: 2,
	}, nil)

	for i := 1; i <= 3; i++ {
		req := httptest.NewRequest(http.MethodGet, "https://sensor.example/archive/hop", nil)
		req.RemoteAddr = "203.0.113.7:5000"
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("hit %d: want %d, got %d", i, want, rec.Code)
		}
	}
}

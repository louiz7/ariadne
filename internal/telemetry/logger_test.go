package telemetry

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTruncatePrefixAndPrivacyDefaults(t *testing.T) {
	if got := TruncatePrefix(netip.MustParseAddr("186.189.90.203")); got != "186.189.90.0/24" {
		t.Fatalf("unexpected v4 prefix: %q", got)
	}
	if got := TruncatePrefix(netip.MustParseAddr("2001:db8:abcd:1234::5")); got != "2001:db8:abcd::/48" {
		t.Fatalf("unexpected v6 prefix: %q", got)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "events.jsonl")
	l, err := NewLogger(path, []byte("test-salt-value-123456"), false, 1024*1024)
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	ip := netip.MustParseAddr("198.51.100.42")
	if err := l.Record(ip, Event{
		Method: "GET",
		Path:   "/archive/node",
		Depth:  3,
		Status: 200,
		Action: "labyrinth",
	}); err != nil {
		t.Fatalf("record: %v", err)
	}
	_ = l.Close()

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if strings.Contains(string(raw), "198.51.100.42") {
		t.Fatal("raw IP leaked when storeRawIP=false")
	}
	var decoded Event
	if err := json.Unmarshal(bytesTrimSpace(raw), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if decoded.IPPrefix != "198.51.100.0/24" || len(decoded.IPHash) != 16 {
		t.Fatalf("unexpected decoded event: %+v", decoded)
	}
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

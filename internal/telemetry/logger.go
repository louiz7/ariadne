package telemetry

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"sync"
	"time"
)

// Event represents one privacy-preserving passive observation emitted to JSONL telemetry.
type Event struct {
	Timestamp    time.Time `json:"ts"`
	IPHash       string    `json:"ip_hash"`
	IPPrefix     string    `json:"ip_prefix"`
	RawIP        string    `json:"raw_ip,omitempty"` // omitted by default (privacy-by-default)
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Depth        int       `json:"depth"`
	Status       int       `json:"status"`
	ResponseByte int       `json:"response_bytes"`
	BallastBytes int       `json:"ballast_bytes"`
	UserAgent    string    `json:"user_agent,omitempty"`
	JA4          string    `json:"ja4,omitempty"`
	JA4H         string    `json:"ja4h,omitempty"`
	TLSVersion   string    `json:"tls_version,omitempty"`
	ALPN         string    `json:"alpn,omitempty"`
	ClaimedBot     string    `json:"claimed_bot,omitempty"`
	BotStatus      string    `json:"bot_status,omitempty"` // verified_bot | spoofed_bot | unverified
	ProbeCategory  string    `json:"probe_category,omitempty"`
	LeakedPrefixes []string  `json:"leaked_prefixes,omitempty"` // truncated /24 or /48 of any global IP leaked in proxy/referer headers
	LeakedRawIPs   []string  `json:"leaked_raw_ips,omitempty"`  // populated only when storeRawIP=true
	SpoofSignals   []string  `json:"spoof_signals,omitempty"`
	Action         string    `json:"action"` // labyrinth | evicted_410 | rate_limited_429 | probe_404
}

// Logger writes bounded, privacy-preserving JSONL telemetry records.
type Logger struct {
	mu         sync.Mutex
	file       *os.File
	salt       []byte
	storeRawIP bool
	maxBytes   int64
	written    int64
}

// NewLogger creates a JSONL telemetry logger. If outPath is empty, events are discarded cleanly.
// If salt is empty, a fresh per-process 32-byte random salt is generated.
func NewLogger(outPath string, salt []byte, storeRawIP bool, maxBytes int64) (*Logger, error) {
	if len(salt) == 0 {
		salt = make([]byte, 32)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
	}
	if maxBytes <= 0 {
		maxBytes = 100 * 1024 * 1024 // 100 MiB default safety cap
	}
	var f *os.File
	var existing int64
	if outPath != "" {
		var err error
		f, err = os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return nil, err
		}
		if st, serr := f.Stat(); serr == nil {
			existing = st.Size()
		}
	}
	return &Logger{
		file:       f,
		salt:       append([]byte(nil), salt...),
		storeRawIP: storeRawIP,
		maxBytes:   maxBytes,
		written:    existing,
	}, nil
}

// Close closes the underlying log file if open.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

// HashIP returns a 16-hex-char HMAC-SHA256 pseudonym for ip using the logger's salt.
func (l *Logger) HashIP(ip netip.Addr) string {
	mac := hmac.New(sha256.New, l.salt)
	mac.Write([]byte("ariadne-ip:"))
	mac.Write([]byte(ip.Unmap().String()))
	return hex.EncodeToString(mac.Sum(nil)[:8])
}

// TruncatePrefix masks an IPv4 address to /24 or an IPv6 address to /48 for privacy-preserving OSINT.
func TruncatePrefix(ip netip.Addr) string {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return "unknown"
	}
	if ip.Is4() {
		p, _ := ip.Prefix(24)
		return p.Masked().String()
	}
	p, _ := ip.Prefix(48)
	return p.Masked().String()
}

// Record populates privacy-safe IP fields and appends one JSONL line if under maxBytes.
func (l *Logger) Record(ip netip.Addr, ev Event) error {
	ip = ip.Unmap()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	ev.IPHash = l.HashIP(ip)
	ev.IPPrefix = TruncatePrefix(ip)
	if l.storeRawIP && ip.IsValid() {
		ev.RawIP = ip.String()
	} else {
		ev.RawIP = ""
		ev.LeakedRawIPs = nil
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	if l.written+int64(len(line)) > l.maxBytes {
		return nil // fail-closed against disk exhaustion
	}
	n, err := l.file.Write(line)
	l.written += int64(n)
	return err
}

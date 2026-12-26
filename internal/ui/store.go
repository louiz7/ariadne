package ui

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/louiz7/ariadne/internal/osint"
)

// TraceInput represents one parsed target line (`<ip> [campaign_sig] [burst_buckets_csv]`).
type TraceInput struct {
	IP           string
	CampaignSig  string
	BurstBuckets []string
}

// ParseTargetLines parses newline- or comma-separated IP lists, ignoring `#` comments.
// Each line may optionally include whitespace-separated campaign signature and comma-separated burst buckets:
//
//	198.51.100.10 c_abc123 2026-12-21T13:48,2026-12-21T13:49
func ParseTargetLines(raw string) []TraceInput {
	seen := make(map[string]struct{})
	var out []TraceInput
	add := func(ip, sig string, bursts []string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || strings.HasPrefix(ip, "#") {
			return
		}
		if _, ok := seen[ip]; ok {
			return
		}
		seen[ip] = struct{}{}
		out = append(out, TraceInput{
			IP:           ip,
			CampaignSig:  strings.TrimSpace(sig),
			BurstBuckets: bursts,
		})
	}

	for _, line := range strings.Split(raw, "\n") {
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if (len(fields) == 1 && strings.Contains(fields[0], ",")) || strings.HasSuffix(fields[0], ",") {
			for _, item := range strings.Split(line, ",") {
				add(item, "", nil)
			}
			continue
		}
		ip := fields[0]
		sig := ""
		if len(fields) >= 2 && fields[1] != "-" {
			sig = fields[1]
		}
		var bursts []string
		if len(fields) >= 3 {
			for _, b := range strings.Split(fields[2], ",") {
				if clean := strings.TrimSpace(b); clean != "" && clean != "-" {
					bursts = append(bursts, clean)
				}
			}
		}
		add(ip, sig, bursts)
	}
	return out
}

// RunRecord persists a complete or in-progress passive trace batch for monitoring in the UI.
type RunRecord struct {
	ID         string               `json:"id"`
	Name       string               `json:"name"`
	Status     string               `json:"status"` // running | done | error
	CreatedAt  string               `json:"created_at"`
	FinishedAt string               `json:"finished_at,omitempty"`
	DurationMs int64                `json:"duration_ms,omitempty"`
	TotalIPs   int                  `json:"total_ips"`
	Completed  int                  `json:"completed"`
	Error      string               `json:"error,omitempty"`
	Reports    []osint.TraceReport  `json:"reports,omitempty"`
	Clusters   []osint.InfraCluster `json:"clusters,omitempty"`
}

// RunSummary is the lightweight list representation of a RunRecord.
type RunSummary struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	Status           string `json:"status"`
	CreatedAt        string `json:"created_at"`
	DurationMs       int64  `json:"duration_ms,omitempty"`
	TotalIPs         int    `json:"total_ips"`
	Completed        int    `json:"completed"`
	ClusterCount     int    `json:"cluster_count"`
	CrossASNCount    int    `json:"cross_asn_count"`
	CompromisedCount int    `json:"compromised_count"`
	HighRiskCount    int    `json:"high_risk_count"`
	LiveDNSCount     int    `json:"live_dns_count"`
	Error            string `json:"error,omitempty"`
}

// Summarize computes KPI counts for a RunRecord.
func (r RunRecord) Summarize() RunSummary {
	cross := 0
	for _, c := range r.Clusters {
		if c.CrossASN {
			cross++
		}
	}
	comp, highRisk, liveDNS := 0, 0, 0
	for _, rep := range r.Reports {
		if len(rep.VerifiedDomains) > 0 {
			liveDNS++
		}
		risk := 0
		for _, a := range rep.Anomalies {
			if a == "compromised_host_candidate" {
				comp++
			}
			if a == "freemail_abuse_contact" || a == "tiny_isolated_asn" || a == "multi_country_arbitrage" || a == "abuse_proxy_service" || a == "peeringdb_absent" || a == "proxy_ports_or_tags_exposed" {
				risk++
			}
		}
		if risk >= 2 {
			highRisk++
		}
	}
	return RunSummary{
		ID:               r.ID,
		Name:             r.Name,
		Status:           r.Status,
		CreatedAt:        r.CreatedAt,
		DurationMs:       r.DurationMs,
		TotalIPs:         r.TotalIPs,
		Completed:        r.Completed,
		ClusterCount:     len(r.Clusters),
		CrossASNCount:    cross,
		CompromisedCount: comp,
		HighRiskCount:    highRisk,
		LiveDNSCount:     liveDNS,
		Error:            r.Error,
	}
}

// Store persists RunRecords as validated JSON files in a local directory plus tracks live runs in memory.
type Store struct {
	dir  string
	mu   sync.RWMutex
	live map[string]*RunRecord
}

// NewStore initializes a RunRecord store backed by dir.
func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = "./ariadne-runs"
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &Store{
		dir:  dir,
		live: make(map[string]*RunRecord),
	}, nil
}

// NewRunID creates a collision-resistant, path-safe run identifier.
func NewRunID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("run-%s-%s", time.Now().UTC().Format("20060102-150405"), hex.EncodeToString(b[:]))
}

// IsValidRunID enforces a strict safe charset to prevent path traversal.
func IsValidRunID(id string) bool {
	if len(id) < 4 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

func (s *Store) filePath(id string) (string, error) {
	if !IsValidRunID(id) {
		return "", errors.New("invalid run id")
	}
	return filepath.Join(s.dir, id+".json"), nil
}

// SetLive registers or updates an in-progress run in memory.
func (s *Store) SetLive(rec *RunRecord) {
	s.mu.Lock()
	cp := *rec
	s.live[rec.ID] = &cp
	s.mu.Unlock()
}

// Save atomically persists a RunRecord to disk and removes its live in-memory entry when complete.
func (s *Store) Save(rec RunRecord) error {
	p, err := s.filePath(rec.ID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if rec.Status != "running" {
		s.mu.Lock()
		delete(s.live, rec.ID)
		s.mu.Unlock()
	}
	return nil
}

// Get loads a RunRecord by validated ID (preferring live in-memory state if currently running).
func (s *Store) Get(id string) (*RunRecord, error) {
	if !IsValidRunID(id) {
		return nil, errors.New("invalid run id")
	}
	s.mu.RLock()
	if lr, ok := s.live[id]; ok {
		cp := *lr
		s.mu.RUnlock()
		return &cp, nil
	}
	s.mu.RUnlock()

	p, err := s.filePath(id)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var rec RunRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

// List returns summaries of all live and persisted runs sorted newest first.
func (s *Store) List() ([]RunSummary, error) {
	seen := make(map[string]RunSummary)

	s.mu.RLock()
	for id, lr := range s.live {
		seen[id] = lr.Summarize()
	}
	s.mu.RUnlock()

	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(e.Name(), ".json")
		if !IsValidRunID(id) {
			continue
		}
		if _, already := seen[id]; already {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, e.Name()))
		if err != nil {
			continue
		}
		var rec RunRecord
		if err := json.Unmarshal(raw, &rec); err != nil || rec.ID == "" {
			continue
		}
		seen[rec.ID] = rec.Summarize()
	}

	out := make([]RunSummary, 0, len(seen))
	for _, sum := range seen {
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

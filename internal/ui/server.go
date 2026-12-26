package ui

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/louiz7/ariadne/internal/osint"
)

//go:embed index.html
var indexHTML []byte

const (
	maxCreateBodyBytes = 256 * 1024 // 256 KiB cap on POST /api/runs
	maxTargetsPerRun   = 500
)

// Server serves the minimal local Ariadne monitoring UI and JSON API.
type Server struct {
	store  *Store
	tracer *osint.Tracer
	mux    *http.ServeMux
}

// NewServer creates an embedded dashboard HTTP handler backed by store and tracer.
func NewServer(store *Store, tracer *osint.Tracer) *Server {
	if tracer == nil {
		tracer = osint.NewTracer()
	}
	s := &Server{
		store:  store,
		tracer: tracer,
		mux:    http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /api/runs", s.handleListRuns)
	s.mux.HandleFunc("GET /api/runs/{id}", s.handleGetRun)
	s.mux.HandleFunc("POST /api/runs", s.handleCreateRun)
	return s
}

// ServeHTTP enforces strict security headers before dispatching requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.mux.ServeHTTP(w, r)
}

// IsLoopbackListen checks whether an address (e.g. "127.0.0.1:8787" or "[::1]:8787") binds strictly to loopback.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

func (s *Server) handleListRuns(w http.ResponseWriter, r *http.Request) {
	runs, err := s.store.List()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list runs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"runs": runs})
}

func (s *Server) handleGetRun(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !IsValidRunID(id) {
		writeJSONError(w, http.StatusBadRequest, "invalid run id")
		return
	}
	rec, err := s.store.Get(id)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "run not found")
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

type createRunRequest struct {
	Name        string `json:"name"`
	Targets     string `json:"targets"`
	SkipCT      bool   `json:"skip_ct"`
	ForceDeep   bool   `json:"force_deep"`
	Concurrency int    `json:"concurrency"`
}

func (s *Server) handleCreateRun(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxCreateBodyBytes)
	var req createRunRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON payload")
		return
	}
	targets := ParseTargetLines(req.Targets)
	if len(targets) == 0 {
		writeJSONError(w, http.StatusBadRequest, "provide at least one public IP")
		return
	}
	if len(targets) > maxTargetsPerRun {
		writeJSONError(w, http.StatusBadRequest, "maximum 500 IPs per UI run")
		return
	}
	workers := req.Concurrency
	if workers < 1 {
		workers = 8
	}
	if workers > 16 {
		workers = 16
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Trace " + time.Now().UTC().Format("15:04:05 UTC")
	}
	if len(name) > 80 {
		name = name[:80]
	}

	rec := &RunRecord{
		ID:        NewRunID(),
		Name:      name,
		Status:    "running",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		TotalIPs:  len(targets),
	}
	s.store.SetLive(rec)

	go s.executeRun(rec, targets, workers, req.SkipCT, req.ForceDeep)

	writeJSON(w, http.StatusAccepted, map[string]any{
		"id":        rec.ID,
		"status":    rec.Status,
		"total_ips": rec.TotalIPs,
	})
}

func (s *Server) executeRun(rec *RunRecord, targets []TraceInput, workers int, skipCT, forceDeep bool) {
	start := time.Now()
	reports := make([]osint.TraceReport, len(targets))
	errs := make([]error, len(targets))
	sem := make(chan struct{}, workers)
	var completed atomic.Int64
	var wg sync.WaitGroup

	for i, tgt := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, t TraceInput) {
			defer wg.Done()
			defer func() { <-sem }()
			opts := osint.TraceOptions{
				SkipCT:       skipCT,
				ForceDeep:    forceDeep,
				CampaignSig:  t.CampaignSig,
				BurstBuckets: t.BurstBuckets,
			}
			rep, err := s.tracer.Trace(context.Background(), t.IP, opts)
			reports[idx] = rep
			errs[idx] = err
			done := int(completed.Add(1))
			s.store.SetLive(&RunRecord{
				ID:        rec.ID,
				Name:      rec.Name,
				Status:    "running",
				CreatedAt: rec.CreatedAt,
				TotalIPs:  rec.TotalIPs,
				Completed: done,
			})
		}(i, tgt)
	}
	wg.Wait()

	var validReports []osint.TraceReport
	var errMsgs []string
	for i, err := range errs {
		if err != nil {
			errMsgs = append(errMsgs, targets[i].IP+": "+err.Error())
			continue
		}
		validReports = append(validReports, reports[i])
	}

	final := RunRecord{
		ID:         rec.ID,
		Name:       rec.Name,
		Status:     "done",
		CreatedAt:  rec.CreatedAt,
		FinishedAt: time.Now().UTC().Format(time.RFC3339),
		DurationMs: time.Since(start).Milliseconds(),
		TotalIPs:   len(targets),
		Completed:  len(targets),
		Reports:    validReports,
		Clusters:   osint.ClusterTraces(validReports),
	}
	if len(validReports) == 0 && len(errMsgs) > 0 {
		final.Status = "error"
		final.Error = errors.New(strings.Join(errMsgs, "; ")).Error()
	} else if len(errMsgs) > 0 {
		final.Error = strings.Join(errMsgs[:min(3, len(errMsgs))], "; ")
	}
	_ = s.store.Save(final)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

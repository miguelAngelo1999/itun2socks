package luxwig

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	DefaultAuditRingSize  = 500
	DefaultAuditBatchSize = 50
	DefaultAuditFlushSec  = 10
	maxAuditBackoff       = 60 * time.Second
)

// AuditConfig configures the central HTTP audit shipper and in-memory ring buffer.
type AuditConfig struct {
	AuditURL         string `json:"auditUrl"`
	BearerToken      string `json:"bearerToken,omitempty"`
	HMACSecret       string `json:"hmacSecret,omitempty"`
	BatchSize        int    `json:"batchSize,omitempty"`
	FlushIntervalSec int    `json:"flushIntervalSec,omitempty"`
	RingSize         int    `json:"ringSize,omitempty"`
}

// AuditEvent is a structured security telemetry event produced by LuxWig.
type AuditEvent struct {
	Timestamp string `json:"timestamp"`
	Kind      string `json:"kind"` // "dlp_block"|"dlp_redact"|"dlp_audit"|"tenant_inject"|"ws_block"|"policy_sync"
	Host      string `json:"host,omitempty"`
	URL       string `json:"url,omitempty"`
	Process   string `json:"process,omitempty"`
	AppId     string `json:"appId,omitempty"`
	RuleID    string `json:"ruleId,omitempty"`
	Action    string `json:"action,omitempty"`
	Detail    string `json:"detail,omitempty"`
}

type auditBatchPayload struct {
	SentAt string       `json:"sentAt"`
	Events []AuditEvent `json:"events"`
}

// AuditShipper maintains a bounded in-memory ring buffer of recent events and
// asynchronously batches and ships events via HTTP JSON POST with backoff and
// drop-oldest overflow protection.
type AuditShipper struct {
	mu       sync.Mutex
	cfg      AuditConfig
	ringCap  int
	ring     []AuditEvent
	ringHead int
	ringLen  int

	maxPending int
	pending    []AuditEvent

	sentCount atomic.Int64
	client    *http.Client

	notifyCh chan struct{}
	stopCh   chan struct{}
	doneCh   chan struct{}
	running  bool
}

// NewAuditShipper creates a thread-safe AuditShipper with bounded memory.
func NewAuditShipper(cfg AuditConfig, client *http.Client) *AuditShipper {
	cfg = normalizeAuditConfig(cfg)
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &AuditShipper{
		cfg:        cfg,
		ringCap:    cfg.RingSize,
		ring:       make([]AuditEvent, cfg.RingSize),
		maxPending: cfg.RingSize,
		client:     client,
		notifyCh:   make(chan struct{}, 1),
	}
}

func normalizeAuditConfig(cfg AuditConfig) AuditConfig {
	if cfg.RingSize <= 0 {
		cfg.RingSize = DefaultAuditRingSize
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = DefaultAuditBatchSize
	}
	if cfg.FlushIntervalSec <= 0 {
		cfg.FlushIntervalSec = DefaultAuditFlushSec
	}
	return cfg
}

// UpdateConfig updates shipper configuration safely without dropping existing events.
func (s *AuditShipper) UpdateConfig(cfg AuditConfig) {
	cfg = normalizeAuditConfig(cfg)
	s.mu.Lock()
	oldRingCap := s.ringCap
	s.cfg = cfg
	if cfg.RingSize != oldRingCap {
		existing := s.recentLocked(0)
		s.ringCap = cfg.RingSize
		s.ring = make([]AuditEvent, cfg.RingSize)
		s.ringHead = 0
		s.ringLen = 0
		if len(existing) > cfg.RingSize {
			existing = existing[len(existing)-cfg.RingSize:]
		}
		for _, ev := range existing {
			s.appendRingLocked(ev)
		}
		s.maxPending = cfg.RingSize
		if len(s.pending) > s.maxPending {
			s.pending = append([]AuditEvent(nil), s.pending[len(s.pending)-s.maxPending:]...)
		}
	}
	s.mu.Unlock()
}

// Record appends ev to the bounded ring buffer and outbound pending queue without blocking.
func (s *AuditShipper) Record(ev AuditEvent) {
	if ev.Timestamp == "" {
		ev.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
	}

	s.mu.Lock()
	s.appendRingLocked(ev)
	if len(s.pending) >= s.maxPending {
		// Drop oldest to guarantee bounded memory on offline endpoints.
		copy(s.pending, s.pending[1:])
		s.pending[len(s.pending)-1] = ev
	} else {
		s.pending = append(s.pending, ev)
	}
	shouldNotify := s.cfg.AuditURL != "" && len(s.pending) >= s.cfg.BatchSize
	s.mu.Unlock()

	if shouldNotify {
		select {
		case s.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (s *AuditShipper) appendRingLocked(ev AuditEvent) {
	if s.ringCap <= 0 {
		return
	}
	idx := (s.ringHead + s.ringLen) % s.ringCap
	if s.ringLen == s.ringCap {
		s.ring[s.ringHead] = ev
		s.ringHead = (s.ringHead + 1) % s.ringCap
	} else {
		s.ring[idx] = ev
		s.ringLen++
	}
}

// Recent returns up to limit most recent audit events (oldest-to-newest).
// Passing limit <= 0 returns all events currently in the ring buffer.
func (s *AuditShipper) Recent(limit int) []AuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recentLocked(limit)
}

func (s *AuditShipper) recentLocked(limit int) []AuditEvent {
	if s.ringLen == 0 {
		return []AuditEvent{}
	}
	count := s.ringLen
	startOffset := 0
	if limit > 0 && limit < count {
		startOffset = count - limit
		count = limit
	}
	out := make([]AuditEvent, count)
	for i := 0; i < count; i++ {
		idx := (s.ringHead + startOffset + i) % s.ringCap
		out[i] = s.ring[idx]
	}
	return out
}

// BufferedCount returns the number of unsent audit events currently buffered.
func (s *AuditShipper) BufferedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending)
}

// SentCount returns the total number of audit events successfully shipped.
func (s *AuditShipper) SentCount() int64 {
	return s.sentCount.Load()
}

// Start launches the background shipping goroutine if not already running.
func (s *AuditShipper) Start() {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	s.running = true
	s.stopCh = make(chan struct{})
	s.doneCh = make(chan struct{})
	stopCh := s.stopCh
	doneCh := s.doneCh
	s.mu.Unlock()

	go s.runLoop(stopCh, doneCh)
}

// Stop terminates the background shipping goroutine cleanly.
func (s *AuditShipper) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	stopCh := s.stopCh
	doneCh := s.doneCh
	s.running = false
	s.mu.Unlock()

	close(stopCh)
	<-doneCh
}

func (s *AuditShipper) runLoop(stopCh, doneCh chan struct{}) {
	defer close(doneCh)

	backoff := time.Duration(0)
	for {
		s.mu.Lock()
		interval := time.Duration(s.cfg.FlushIntervalSec) * time.Second
		if interval <= 0 {
			interval = DefaultAuditFlushSec * time.Second
		}
		hasURL := strings.TrimSpace(s.cfg.AuditURL) != ""
		s.mu.Unlock()

		wait := interval
		if backoff > 0 {
			wait = backoff
		}

		timer := time.NewTimer(wait)
		select {
		case <-stopCh:
			timer.Stop()
			return
		case <-s.notifyCh:
			timer.Stop()
		case <-timer.C:
		}

		if !hasURL {
			backoff = 0
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_, err := s.flushOnce(ctx)
		cancel()
		if err != nil {
			if backoff == 0 {
				backoff = time.Second
			} else {
				backoff *= 2
				if backoff > maxAuditBackoff {
					backoff = maxAuditBackoff
				}
			}
		} else {
			backoff = 0
		}
	}
}

// Flush drains all currently pending batches to AuditURL synchronously.
// If AuditURL is empty, returns (0, nil).
func (s *AuditShipper) Flush(ctx context.Context) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	totalSent := 0
	for {
		s.mu.Lock()
		hasURL := strings.TrimSpace(s.cfg.AuditURL) != ""
		hasPending := len(s.pending) > 0
		s.mu.Unlock()

		if !hasURL || !hasPending {
			return totalSent, nil
		}
		n, err := s.flushOnce(ctx)
		totalSent += n
		if err != nil {
			return totalSent, err
		}
		if n == 0 {
			return totalSent, nil
		}
	}
}

func (s *AuditShipper) flushOnce(ctx context.Context) (int, error) {
	s.mu.Lock()
	cfg := s.cfg
	if strings.TrimSpace(cfg.AuditURL) == "" || len(s.pending) == 0 {
		s.mu.Unlock()
		return 0, nil
	}
	batchSize := cfg.BatchSize
	if batchSize <= 0 || batchSize > len(s.pending) {
		batchSize = len(s.pending)
	}
	batch := make([]AuditEvent, batchSize)
	copy(batch, s.pending[:batchSize])
	s.pending = append(s.pending[:0], s.pending[batchSize:]...)
	client := s.client
	s.mu.Unlock()

	payload := auditBatchPayload{
		SentAt: time.Now().UTC().Format(time.RFC3339),
		Events: batch,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		s.requeueFront(batch)
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.AuditURL, bytes.NewReader(body))
	if err != nil {
		s.requeueFront(batch)
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cfg.BearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.BearerToken)
	}
	if cfg.HMACSecret != "" {
		req.Header.Set(policySigHeader, SignPolicyPayload(body, cfg.HMACSecret))
	}

	resp, err := client.Do(req)
	if err != nil {
		s.requeueFront(batch)
		return 0, err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.requeueFront(batch)
		return 0, fmt.Errorf("audit collector returned HTTP %d", resp.StatusCode)
	}

	s.sentCount.Add(int64(len(batch)))
	return len(batch), nil
}

func (s *AuditShipper) requeueFront(batch []AuditEvent) {
	if len(batch) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	combined := make([]AuditEvent, 0, len(batch)+len(s.pending))
	combined = append(combined, batch...)
	combined = append(combined, s.pending...)
	if len(combined) > s.maxPending {
		combined = combined[len(combined)-s.maxPending:]
	}
	s.pending = combined
}

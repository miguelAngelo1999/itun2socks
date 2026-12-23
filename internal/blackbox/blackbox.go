// Package blackbox records timestamped incident events for post-mortem diagnosis.
//
// When something goes wrong — proxy auth rejected, all connections failing,
// credential expiry, failover — the blackbox captures the event with full context
// so a developer can read back what happened without guessing from interleaved
// debug logs.
//
// Events are persisted to a ring-buffer JSON file (blackbox.json, max 500 entries).
// The Flutter app can read it via GET /blackbox, and scripts can parse it.
package blackbox

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/policy"
	"github.com/igoogolx/itun2socks/pkg/log"
)

// Event is a single blackbox entry.
type Event struct {
	Time    string `json:"time"`
	Type    string `json:"type"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

const maxEvents = 500

var (
	mu     sync.Mutex
	events []Event
	path   string
)

func init() {
	// Will be set properly once homeDir is known via Init().
	events = make([]Event, 0, maxEvents)
}

// Init sets the storage path and loads any existing events from disk.
func Init() {
	mu.Lock()
	defer mu.Unlock()

	dir := constants.Path.HomeDir()
	if dir == "" {
		return
	}
	path = filepath.Join(dir, "blackbox.json")

	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	_ = json.Unmarshal(data, &events)
	if len(events) > maxEvents {
		events = events[len(events)-maxEvents:]
	}
}

// Record adds an event to the blackbox.
func Record(eventType, message string, data ...any) {
	mu.Lock()
	defer mu.Unlock()

	var d any
	if len(data) > 0 {
		d = data[0]
	}

	e := Event{
		Time:    time.Now().Format(time.RFC3339),
		Type:    eventType,
		Message: message,
		Data:    d,
	}

	events = append(events, e)
	if len(events) > maxEvents {
		events = events[len(events)-maxEvents:]
	}

	log.Infoln("[blackbox] %s: %s", eventType, message)
	persist()
}

// Events returns all recorded events (newest last).
func Events() []Event {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Event, len(events))
	copy(out, events)
	return out
}

// Since returns events after the given time.
func Since(t time.Time) []Event {
	mu.Lock()
	defer mu.Unlock()
	var out []Event
	for _, e := range events {
		parsed, err := time.Parse(time.RFC3339, e.Time)
		if err == nil && parsed.After(t) {
			out = append(out, e)
		}
	}
	return out
}

func persist() {
	if path == "" {
		return
	}
	data, err := json.MarshalIndent(events, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(path, data, 0o644)
	policy.ChownToSudoUser(path)
}

// ── Convenience recorders for common incidents ──────────────────────────────

func ProxyConnectFailed(proxyId, proxyName, addr, reason string) {
	Record("proxy-connect-failed", fmt.Sprintf("%s (%s) at %s: %s", proxyName, proxyId[:8], addr, reason), map[string]string{
		"proxyId": proxyId, "proxyName": proxyName, "addr": addr, "reason": reason,
	})
}

func ProxyAuthFailed(proxyId, proxyName, addr string, statusCode int) {
	Record("proxy-auth-failed", fmt.Sprintf("%s at %s returned %d", proxyName, addr, statusCode), map[string]any{
		"proxyId": proxyId, "proxyName": proxyName, "addr": addr, "statusCode": statusCode,
	})
}

func CredentialExpired(proxyIds []string) {
	Record("credential-expired", fmt.Sprintf("expired: %v", proxyIds), map[string]any{
		"proxyIds": proxyIds,
	})
}

// NotifyAuthFailed is set by the API layer. The health-check calls it when the
// selected proxy returns 407 (auth no longer valid), so the UI can prompt the
// user to retype the password. Lives here as a hook to avoid an import cycle
// (blackbox must not import configuration/api).
var NotifyAuthFailed func()

// Auth-failure latch. Require multiple consecutive upstream 407 responses
// spanning at least authFailMinSpan (with zero successful proxy dials in
// between) before latching and prompting the user to retype credentials — a
// sub-second burst of parallel sockets hitting a corporate Squid/AD auth hiccup
// must never falsely blame an unchanged password. Even once latched, permit
// periodic self-healing probe dials so recovery clears the latch automatically.
var (
	authFailThreshold      = 4
	authFailMinSpan        = 3 * time.Second
	authFailWindow         = 30 * time.Second
	authLatchProbeInterval = 15 * time.Second
	authNotifyCooldown     = 30 * time.Second
)

var (
	authLatchMu          sync.Mutex
	authLatched          bool
	authConsecutiveFails int
	authFirstFailAt      time.Time
	authNotifiedAt       time.Time
	authLastProbeAt      time.Time
)

// ReportAuthFailed records an upstream 407 on the data path. Transient blips (< 4
// consecutive 407s in 30s) do not latch or prompt the UI. Once the threshold is
// reached, it latches and debounces UI notifications.
func ReportAuthFailed(proxyAddr string) {
	now := time.Now()
	authLatchMu.Lock()
	if authLatched {
		authLastProbeAt = now
		notify := now.Sub(authNotifiedAt) > authNotifyCooldown
		if notify {
			authNotifiedAt = now
		}
		authLatchMu.Unlock()
		if notify && NotifyAuthFailed != nil {
			NotifyAuthFailed()
		}
		return
	}

	if authFirstFailAt.IsZero() || now.Sub(authFirstFailAt) > authFailWindow {
		authConsecutiveFails = 0
		authFirstFailAt = now
	}
	authConsecutiveFails++
	if authConsecutiveFails < authFailThreshold || now.Sub(authFirstFailAt) < authFailMinSpan {
		fails := authConsecutiveFails
		authLatchMu.Unlock()
		if fails <= authFailThreshold {
			Record("proxy-auth-blip", fmt.Sprintf("transient upstream 407 (%d/%d) from %s", fails, authFailThreshold, proxyAddr), nil)
		}
		return
	}

	authLatched = true
	authLastProbeAt = now
	authNotifiedAt = now
	authLatchMu.Unlock()

	Record("proxy-auth-rejected", "upstream 407 threshold reached on data path from "+proxyAddr, nil)
	if NotifyAuthFailed != nil {
		NotifyAuthFailed()
	}
}

// ReportAuthSuccess clears any pending 407 failure streak or active auth latch
// when an upstream proxy dial succeeds, allowing transient auth hiccups to
// self-heal without forcing a password prompt.
func ReportAuthSuccess() {
	authLatchMu.Lock()
	wasLatched := authLatched
	authLatched = false
	authConsecutiveFails = 0
	authFirstFailAt = time.Time{}
	authNotifiedAt = time.Time{}
	authLastProbeAt = time.Time{}
	authLatchMu.Unlock()

	if wasLatched {
		Record("proxy-auth-recovered", "upstream proxy auth succeeded — cleared auth latch", nil)
	}
}

// IsAuthLatched reports whether the selected proxy's credentials were rejected
// repeatedly by the upstream and not yet corrected. Every authLatchProbeInterval
// it lets one probe dial through so transient upstream recovery self-heals.
func IsAuthLatched() bool {
	now := time.Now()
	authLatchMu.Lock()
	defer authLatchMu.Unlock()
	if !authLatched {
		return false
	}
	if authLatchProbeInterval > 0 && now.Sub(authLastProbeAt) >= authLatchProbeInterval {
		authLastProbeAt = now
		return false
	}
	return true
}

// ClearAuthLatch resets the latch and streak. Called when the manager (re)starts.
func ClearAuthLatch() {
	authLatchMu.Lock()
	authLatched = false
	authConsecutiveFails = 0
	authFirstFailAt = time.Time{}
	authNotifiedAt = time.Time{}
	authLastProbeAt = time.Time{}
	authLatchMu.Unlock()
}

func FailoverAttempt(fromId, toId, toName string, success bool) {
	Record("failover", fmt.Sprintf("from %s to %s (%s) success=%v", fromId[:8], toId[:8], toName, success), map[string]any{
		"fromId": fromId, "toId": toId, "toName": toName, "success": success,
	})
}

func ManagerStarted() {
	Record("manager-started", "proxy manager started", nil)
}

func ManagerStopped(reason string) {
	Record("manager-stopped", reason, nil)
}

func ConnectivityLost(reason string) {
	Record("connectivity-lost", reason, nil)
}

func ConnectivityRestored() {
	Record("connectivity-restored", "internet reachable again", nil)
}

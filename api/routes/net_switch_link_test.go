package routes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/igoogolx/itun2socks/pkg/network_iface"
)

func newVPNDropController(t *testing.T) (*fakeSwitchEnv, *switchController) {
	t.Helper()
	env := newMultiProxyEnv()
	// The upstream behind the VPN is gone; a local backup is fine.
	env.proxyAlive["pref"] = false
	health := map[string]ProbeResult{
		"pref": {ProxyID: "pref", Alive: false, Err: fmt.Errorf("dial tcp 10.10.102.240:8082: i/o timeout")},
		"bak1": {ProxyID: "bak1", Alive: true},
		"bak2": {ProxyID: "bak2", Alive: true},
		"pac1": {ProxyID: "pac1", Alive: true},
	}
	ctrl := env.newController(false) // auto-switch OFF (user's setting)
	ctrl.stayConnected = true
	ctrl.probeHealthFn = func(c ProxyCandidate) ProbeResult {
		r := health[c.ID]
		r.ProxyID = c.ID
		return r
	}
	return env, ctrl
}

func waitForState(ctrl *switchController, want switchState, wantID string, timeout time.Duration) SwitchStatus {
	deadline := time.Now().Add(timeout)
	for {
		st := ctrl.Status()
		if (st.State == want && st.ActiveProxyID == wantID) || time.Now().After(deadline) {
			return st
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func waitIdle(ctrl *switchController) {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ctrl.mu.Lock()
		probing := ctrl.probing
		ctrl.mu.Unlock()
		if !probing {
			ctrl.stayTickMu.Lock()
			ctrl.stayTickMu.Unlock() //nolint:staticcheck // wait for in-flight tick
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// After a VPN drop the selected upstream is unreachable. With Stay-Connected ON
// and auto-switch OFF, a network-change trigger must fail over to a healthy
// backup on the FIRST failed probe instead of waiting for two 30s ticks.
func TestStayConnected_NetworkChangeFailsOverImmediately(t *testing.T) {
	for _, reason := range []string{"connectivity-change", "upstream-change", "resume"} {
		t.Run(reason, func(t *testing.T) {
			env, ctrl := newVPNDropController(t)
			ctrl.Trigger(reason)
			st := waitForState(ctrl, stateFailover, "bak1", 2*time.Second)
			waitIdle(ctrl)
			if st.State != stateFailover || st.ActiveProxyID != "bak1" {
				t.Fatalf("expected immediate failover to bak1 after %s, got %+v", reason, st)
			}
			if env.corpCloseConnFlag {
				t.Fatal("failover must keep existing connections (closeExisting=false)")
			}
		})
	}
}

// A non-network trigger keeps the anti-flapping threshold: one failure alone
// must not move traffic off the user's proxy.
func TestStayConnected_NonNetworkTriggerKeepsHysteresis(t *testing.T) {
	_, ctrl := newVPNDropController(t)
	ctrl.Trigger("auto")
	time.Sleep(100 * time.Millisecond)
	waitIdle(ctrl)
	if st := ctrl.Status(); st.ActiveProxyID != "pref" {
		t.Fatalf("non-network trigger must not fast-failover, got %+v", st)
	}
}

// Fast check must not run while Lux is stopped.
func TestStayConnected_NetworkChangeSkippedWhenStopped(t *testing.T) {
	env, ctrl := newVPNDropController(t)
	env.mu.Lock()
	env.managerStarted = false
	env.mu.Unlock()
	ctrl.Trigger("connectivity-change")
	time.Sleep(100 * time.Millisecond)
	waitIdle(ctrl)
	if st := ctrl.Status(); st.ActiveProxyID != "pref" || st.State != stateCorporate {
		t.Fatalf("stopped manager must not fail over, got %+v", st)
	}
}

func TestNetSwitchLink_ReportsPhysicalLink(t *testing.T) {
	orig := physicalLinksFn
	defer func() { physicalLinksFn = orig }()

	cases := []struct {
		name  string
		links []network_iface.PhysicalLink
		want  bool
	}{
		{"cable up during VPN drop", []network_iface.PhysicalLink{{Name: "en7", Addrs: []string{"192.168.1.14"}}}, true},
		{"no link", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			physicalLinksFn = func() ([]network_iface.PhysicalLink, error) { return tc.links, nil }
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/link", nil)
			netSwitchRouter().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
			}
			var body struct {
				HasPhysicalLink bool                         `json:"hasPhysicalLink"`
				Links           []network_iface.PhysicalLink `json:"links"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatal(err)
			}
			if body.HasPhysicalLink != tc.want {
				t.Fatalf("hasPhysicalLink=%v, want %v", body.HasPhysicalLink, tc.want)
			}
			if body.Links == nil {
				t.Fatal("links must be [] not null")
			}
		})
	}
}

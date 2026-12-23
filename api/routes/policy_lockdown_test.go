package routes

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/policy"
)

func setupPolicyRouteEnv(t *testing.T, policyJSON string, isAdmin bool) (polPath string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	polPath = filepath.Join(dir, "policy.json")
	seedPath := filepath.Join(dir, "seed_config.json")

	prevCfg, _ := configuration.GetConfigFilePath()
	configuration.SetConfigFilePath(cfgPath)
	policy.SetPolicyPath(polPath)
	policy.SetSeedConfigPath(seedPath)
	restoreAdmin := policy.SetAdminCheckOverride(func(string) bool { return isAdmin })

	if policyJSON != "" {
		if err := os.WriteFile(polPath, []byte(policyJSON), 0644); err != nil {
			t.Fatal(err)
		}
	}

	var cfg configuration.Config
	cfg.Proxy = []map[string]any{
		{"id": "p-http", "type": "http", "name": "CorpHTTP", "server": "10.0.0.10", "port": float64(3128), "username": "old", "password": "oldpw"},
		{"id": "p-http-2", "type": "http", "name": "BackupHTTP", "server": "10.0.0.11", "port": float64(3128), "username": "u2", "password": "pw2"},
		{"id": "p-ss", "type": "ss", "name": "SS", "server": "10.0.0.20", "port": float64(8388), "cipher": "aes-256-gcm", "password": "ss-pw"},
	}
	cfg.Selected.Proxy = "p-http"
	cfg.Selected.Rule = "custom_rules"
	cfg.Setting.Mode = "mixed"
	if err := configuration.Write(cfg); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		restoreAdmin()
		configuration.SetConfigFilePath(prevCfg)
		policy.SetPolicyPath("")
		policy.SetSeedConfigPath("")
	})
	return polPath
}

func newTestAPIRouter() *chi.Mux {
	r := chi.NewRouter()
	r.Get("/legacy", serveLegacyDashboard)
	r.Mount("/policy", policyRouter())
	r.Mount("/setting", settingRouter())
	r.Mount("/rules", ruleRouter())
	r.Mount("/selected", selectedRouter())
	r.Mount("/proxies", proxyRouter())
	r.Mount("/subscription", subscriptionRouter())
	r.Mount("/config", configRouter())
	r.Mount("/manager", managerRouter())
	r.Mount("/mitm", mitmRouter())
	r.Mount("/luxwig", luxwigRouter())
	r.Mount("/net-switch", netSwitchRouter())
	r.Mount("/recovery", recoveryRouter())
	r.Mount("/connection", connectionRouter())
	FileServer(r)
	return r
}

func doReq(r http.Handler, method, path, body string) *httptest.ResponseRecorder {
	var buf *bytes.Buffer
	if body != "" {
		buf = bytes.NewBufferString(body)
	} else {
		buf = bytes.NewBuffer(nil)
	}
	req := httptest.NewRequest(method, path, buf)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestGetPolicyEndpoint(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"promptCredsOnLogin":"login","clearCredsOnLogoff":true,"allowProxySwitching":false,"lockQuit":true,"defaultMode":"mixed"}`, false)
	restoreSess := policy.SetOSSessionIDOverride(func(string) string { return "mac:1797245917:1798051588:501" })
	defer restoreSess()
	r := newTestAPIRouter()

	rec := doReq(r, http.MethodGet, "/policy/", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /policy expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("decode raw policy json: %v", err)
	}
	if raw["osSessionId"] != "mac:1797245917:1798051588:501" {
		t.Fatalf("expected osSessionId in JSON response, got %v", raw["osSessionId"])
	}
	rawPol, _ := raw["policy"].(map[string]any)
	if rawPol["promptAdmins"] != true {
		t.Fatalf("expected policy.promptAdmins=true when omitted, got %v", rawPol["promptAdmins"])
	}
	var st policy.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode policy status: %v", err)
	}
	if !st.Managed || st.IsAdmin || !st.IsRestricted || !st.Policy.LockQuit || st.Policy.AllowProxySwitching || !st.Policy.PromptAdmins || st.OSSessionID != "mac:1797245917:1798051588:501" {
		t.Fatalf("unexpected policy status: %+v", st)
	}

	// Explicit promptAdmins: false is exposed as false.
	setupPolicyRouteEnv(t, `{"version":1,"promptAdmins":false}`, true)
	rec2 := doReq(r, http.MethodGet, "/policy/", "")
	if rec2.Code != http.StatusOK {
		t.Fatalf("GET /policy (promptAdmins=false) expected 200, got %d", rec2.Code)
	}
	var st2 policy.Status
	if err := json.Unmarshal(rec2.Body.Bytes(), &st2); err != nil {
		t.Fatalf("decode policy status 2: %v", err)
	}
	if st2.Policy.PromptAdmins {
		t.Fatalf("expected promptAdmins=false when explicitly set, got %+v", st2)
	}
}

func TestRestrictedSessionEnforces403OnLockedEndpoints(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"allowProxySwitching":false,"lockQuit":true}`, false)
	r := newTestAPIRouter()

	blocked := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPut, "/setting/", `{"mode":"system"}`},
		{http.MethodPut, "/setting/reset-config", ""},
		{http.MethodPost, "/selected/rule", `{"id":"proxy_all"}`},
		{http.MethodPost, "/selected/proxy", `{"id":"p-http-2"}`},
		{http.MethodPut, "/rules/customized", `{"rules":["DOMAIN,a.com,DIRECT"]}`},
		{http.MethodPost, "/rules/customized", `{"oldRule":"a","newRule":"b"}`},
		{http.MethodDelete, "/rules/customized", `{"rules":["a"]}`},
		{http.MethodPost, "/rules/customized/reorder", `{"rules":["a"]}`},
		{http.MethodPost, "/rules/customized/toggle", `{"rule":"a"}`},
		{http.MethodPost, "/rules/items", `{"conditions":[{"type":"DOMAIN","value":"a.com"}],"policy":{"kind":"direct"}}`},
		{http.MethodPatch, "/rules/items/1", `{"conditions":[{"type":"DOMAIN","value":"a.com"}],"policy":{"kind":"direct"}}`},
		{http.MethodDelete, "/rules/items/1", ""},
		{http.MethodPost, "/rules/items/1/toggle", ""},
		{http.MethodPost, "/rules/items/1/group", `{"groupId":"g1"}`},
		{http.MethodPost, "/rules/items/reorder", `{"groupId":"","ids":["1"]}`},
		{http.MethodPost, "/rules/groups", `{"name":"g"}`},
		{http.MethodPatch, "/rules/groups/g1", `{"name":"g2"}`},
		{http.MethodDelete, "/rules/groups/g1", ""},
		{http.MethodPost, "/rules/groups/reorder", `{"ids":["g1"]}`},
		{http.MethodPut, "/proxies/", `{"type":"http","server":"1.2.3.4","port":8080}`},
		{http.MethodDelete, "/proxies/", `{"ids":["p-http"]}`},
		{http.MethodDelete, "/proxies/all", ""},
		{http.MethodPost, "/proxies/p-http/lock-password", ""},
		{http.MethodPost, "/proxies/detect", ""},
		{http.MethodPost, "/proxies/install-cert", `{"pem":"bad"}`},
		{http.MethodPut, "/subscription/", `{"proxies":[],"subscriptionUrl":"https://x"}`},
		{http.MethodDelete, "/subscription/", `{"id":"s1"}`},
		{http.MethodPost, "/subscription/", `{"subscription":{"id":"s1"}}`},
		{http.MethodPost, "/subscription/proxies", `{"subscriptionId":"s1","proxies":[]}`},
		{http.MethodPost, "/subscription/url", `{"url":"https://x"}`},
		{http.MethodGet, "/config/", ""},
		{http.MethodPut, "/config/", `{}`},
		{http.MethodPost, "/manager/exit", ""},
		{http.MethodPost, "/mitm/config", `{"enabled":false}`},
		{http.MethodPost, "/mitm/ca/install", ""},
		{http.MethodPost, "/mitm/ca/uninstall", ""},
		{http.MethodPost, "/mitm/ca/regenerate", `{}`},
		{http.MethodDelete, "/mitm/telemetry", ""},
		{http.MethodPost, "/mitm/bypass", `{"host":"example.com","action":"add"}`},
		{http.MethodPost, "/luxwig/config", `{}`},
		{http.MethodPost, "/luxwig/lock", `{}`},
		{http.MethodPost, "/luxwig/unlock", `{}`},
		{http.MethodPost, "/luxwig/policy/sync", ""},
		{http.MethodPost, "/luxwig/audit/flush", ""},
		{http.MethodPost, "/net-switch/config", `{"enabled":false}`},
		{http.MethodPost, "/net-switch/trigger", `{"reason":"manual"}`},
		{http.MethodPost, "/net-switch/manual-select", `{"proxyId":"p-http"}`},
		{http.MethodPost, "/recovery/reset-proxy", ""},
		{http.MethodDelete, "/connection/", ""},
		{http.MethodDelete, "/connection/conn-1", ""},
		{http.MethodPost, "/proxies/p-ss/reset-password", ""},
		{http.MethodGet, "/", ""},
		{http.MethodGet, "/index.html", ""},
		{http.MethodGet, "/legacy", ""},
	}

	for _, tc := range blocked {
		rec := doReq(r, tc.method, tc.path, tc.body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s %s expected 403 for restricted user, got %d: %s", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestRestrictedSessionAllowProxySwitchingTrue(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"allowProxySwitching":true}`, false)
	r := newTestAPIRouter()

	prevStarted := selectedManagerIsStarted
	selectedManagerIsStarted = func() bool { return false }
	defer func() { selectedManagerIsStarted = prevStarted }()

	rec := doReq(r, http.MethodPost, "/selected/proxy", `{"id":"p-http-2"}`)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("POST /selected/proxy expected 204 when allowProxySwitching=true, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestRestrictedSessionUpdateProxyCredentialsOnly(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true}`, false)
	r := newTestAPIRouter()

	// 1. Tampering with server/port/type/id MUST return 403
	tamperPayloads := []string{
		`{"server":"evil.example","username":"alice","password":"pw"}`,
		`{"port":9999,"username":"alice","password":"pw"}`,
		`{"type":"socks5","username":"alice","password":"pw"}`,
		`{"id":"p-http-2","username":"alice","password":"pw"}`,
		`{"name":"Hacked","username":"alice","password":"pw"}`,
		`{"pacUrl":"http://evil.example/wpad.dat","username":"alice","password":"pw"}`,
		`{"subscription":"sub-evil","username":"alice","password":"pw"}`,
	}
	for _, body := range tamperPayloads {
		rec := doReq(r, http.MethodPost, "/proxies/p-http", body)
		if rec.Code != http.StatusForbidden {
			t.Errorf("POST /proxies/p-http with %s expected 403, got %d: %s", body, rec.Code, rec.Body.String())
		}
	}

	// 2. Non-http/socks5 proxy update MUST return 403
	recSS := doReq(r, http.MethodPost, "/proxies/p-ss", `{"password":"newpw"}`)
	if recSS.Code != http.StatusForbidden {
		t.Fatalf("POST /proxies/p-ss expected 403, got %d", recSS.Code)
	}

	// 3. Credentials-only update on http proxy succeeds and preserves structural fields
	recOK := doReq(r, http.MethodPost, "/proxies/p-http", `{"username":"alice","password":"new-secret"}`)
	if recOK.Code != http.StatusNoContent {
		t.Fatalf("POST /proxies/p-http creds-only expected 204, got %d: %s", recOK.Code, recOK.Body.String())
	}
	updated, err := configuration.GetProxy("p-http")
	if err != nil {
		t.Fatal(err)
	}
	if updated["server"] != "10.0.0.10" || updated["port"] != float64(3128) || updated["name"] != "CorpHTTP" {
		t.Fatalf("structural fields were altered: %+v", updated)
	}
	if updated["username"] != "alice" || updated["password"] != "new-secret" {
		t.Fatalf("credentials not updated: %+v", updated)
	}

	// 4. POST /proxies/clear-credentials is allowed for restricted users
	recClear := doReq(r, http.MethodPost, "/proxies/clear-credentials", `{"clearUsername":true}`)
	if recClear.Code != http.StatusOK {
		t.Fatalf("POST /proxies/clear-credentials expected 200, got %d: %s", recClear.Code, recClear.Body.String())
	}
	var clearResp map[string]int
	if err := json.Unmarshal(recClear.Body.Bytes(), &clearResp); err != nil {
		t.Fatal(err)
	}
	if clearResp["cleared"] != 2 {
		t.Fatalf("expected 2 http/socks5 proxies cleared, got %+v", clearResp)
	}
}

func TestAdminSessionAllowedWhenManaged(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"allowProxySwitching":false,"lockQuit":true}`, true)
	r := newTestAPIRouter()

	recCfg := doReq(r, http.MethodGet, "/config/", "")
	if recCfg.Code != http.StatusOK {
		t.Fatalf("admin GET /config expected 200, got %d: %s", recCfg.Code, recCfg.Body.String())
	}

	recSetting := doReq(r, http.MethodPut, "/setting/", `{"mode":"system"}`)
	if recSetting.Code != http.StatusNoContent {
		t.Fatalf("admin PUT /setting expected 204, got %d: %s", recSetting.Code, recSetting.Body.String())
	}

	recUI := doReq(r, http.MethodGet, "/", "")
	if recUI.Code == http.StatusForbidden {
		t.Fatalf("admin GET / must not return 403")
	}

	recProxy := doReq(r, http.MethodPost, "/proxies/p-http", `{"id":"p-http","type":"http","name":"CorpHTTP","server":"10.0.0.99","port":8080,"username":"u","password":"p"}`)
	if recProxy.Code != http.StatusNoContent {
		t.Fatalf("admin POST /proxies/p-http expected 204, got %d: %s", recProxy.Code, recProxy.Body.String())
	}
}

func TestServiceControlHeaderBypassesLockQuit(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"lockQuit":true}`, false)
	t.Setenv(serviceControlSecretEnv, "internal-control-secret-xyz")

	closedCalled := false
	exitCode := -1
	prevClose := closeManagerOnExitFn
	prevExit := exitProcessFn
	closeManagerOnExitFn = func() error {
		closedCalled = true
		return nil
	}
	exitProcessFn = func(code int) {
		exitCode = code
	}
	t.Cleanup(func() {
		closeManagerOnExitFn = prevClose
		exitProcessFn = prevExit
	})

	r := newTestAPIRouter()

	// 1. GUI/standard user call without control header -> 403
	recNoHdr := doReq(r, http.MethodPost, "/manager/exit", "")
	if recNoHdr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without control header, got %d", recNoHdr.Code)
	}
	if closedCalled || exitCode != -1 {
		t.Fatalf("manager close or exit must not run on unauthorized exit")
	}

	// 2. Wrong control header -> 403
	reqBad := httptest.NewRequest(http.MethodPost, "/manager/exit", nil)
	reqBad.Header.Set(serviceControlHeader, "wrong-secret")
	recBad := httptest.NewRecorder()
	r.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong control header, got %d", recBad.Code)
	}
	if closedCalled || exitCode != -1 {
		t.Fatalf("manager close or exit must not run on wrong control header")
	}

	// 3. Valid internal control header bypasses LockQuit
	reqOK := httptest.NewRequest(http.MethodPost, "/manager/exit", nil)
	reqOK.Header.Set(serviceControlHeader, "internal-control-secret-xyz")
	recOK := httptest.NewRecorder()
	r.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid control header, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if !closedCalled || exitCode != 0 {
		t.Fatalf("expected manager.Close() and exit(0), got closed=%v code=%d", closedCalled, exitCode)
	}
}

func TestRestrictedSessionProxySecretRedactionAndResetPassword(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true}`, false)

	// Add passwd and auth_str aliases onto p-ss so we verify all 3 are redacted.
	cfg, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	for i := range cfg.Proxy {
		if cfg.Proxy[i]["id"] == "p-ss" {
			cfg.Proxy[i]["passwd"] = "ss-passwd-alias"
			cfg.Proxy[i]["auth_str"] = "ss-auth-alias"
		}
	}
	if err := configuration.Write(cfg); err != nil {
		t.Fatal(err)
	}

	r := newTestAPIRouter()

	// GET /proxies/p-ss redacts secrets in restricted session
	recGet := doReq(r, http.MethodGet, "/proxies/p-ss", "")
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET /proxies/p-ss expected 200, got %d: %s", recGet.Code, recGet.Body.String())
	}
	var gotSS map[string]any
	if err := json.Unmarshal(recGet.Body.Bytes(), &gotSS); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"password", "passwd", "auth_str"} {
		if _, exists := gotSS[field]; exists {
			t.Fatalf("restricted GET /proxies/p-ss leaked %q: %+v", field, gotSS)
		}
	}

	// GET /proxies/ also strips secrets on all proxies
	recList := doReq(r, http.MethodGet, "/proxies/", "")
	if recList.Code != http.StatusOK {
		t.Fatalf("GET /proxies/ expected 200, got %d", recList.Code)
	}
	var listResp struct {
		Proxies []map[string]any `json:"proxies"`
	}
	if err := json.Unmarshal(recList.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	for _, p := range listResp.Proxies {
		for _, field := range []string{"password", "passwd", "auth_str"} {
			if _, exists := p[field]; exists {
				t.Fatalf("restricted GET /proxies/ leaked %q on %v", field, p["id"])
			}
		}
	}

	// Non-http/socks5 reset-password -> 403 and preserves secret
	recResetSS := doReq(r, http.MethodPost, "/proxies/p-ss/reset-password", "")
	if recResetSS.Code != http.StatusForbidden {
		t.Fatalf("POST /proxies/p-ss/reset-password expected 403, got %d", recResetSS.Code)
	}
	ssAfter, err := configuration.GetProxy("p-ss")
	if err != nil {
		t.Fatal(err)
	}
	if ssAfter["password"] != "ss-pw" {
		t.Fatalf("p-ss password should remain intact, got %v", ssAfter["password"])
	}

	// Missing proxy reset-password -> 403 in restricted session
	recResetMissing := doReq(r, http.MethodPost, "/proxies/does-not-exist/reset-password", "")
	if recResetMissing.Code != http.StatusForbidden {
		t.Fatalf("POST /proxies/does-not-exist/reset-password expected 403, got %d", recResetMissing.Code)
	}

	// http proxy reset-password -> 204 in restricted session
	recResetHTTP := doReq(r, http.MethodPost, "/proxies/p-http/reset-password", "")
	if recResetHTTP.Code != http.StatusNoContent {
		t.Fatalf("POST /proxies/p-http/reset-password expected 204, got %d: %s", recResetHTTP.Code, recResetHTTP.Body.String())
	}

	// Admin session can still read p-ss password
	restoreAdmin := policy.SetAdminCheckOverride(func(string) bool { return true })
	defer restoreAdmin()
	recAdminGet := doReq(r, http.MethodGet, "/proxies/p-ss", "")
	if recAdminGet.Code != http.StatusOK {
		t.Fatalf("admin GET /proxies/p-ss expected 200, got %d", recAdminGet.Code)
	}
	var adminSS map[string]any
	if err := json.Unmarshal(recAdminGet.Body.Bytes(), &adminSS); err != nil {
		t.Fatal(err)
	}
	if adminSS["password"] != "ss-pw" {
		t.Fatalf("admin GET /proxies/p-ss should include password, got %+v", adminSS)
	}
}

func TestRestrictedSessionUpdateProxyPacURLAndStaleAliases(t *testing.T) {
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true}`, false)

	cfg, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Proxy = append(cfg.Proxy, map[string]any{
		"id":       "p-pac",
		"type":     "http",
		"name":     "CorpPAC",
		"server":   "10.0.0.12",
		"port":     float64(3128),
		"pacUrl":   "corp.local/wpad.dat",
		"username": "olduser",
		"password": "oldpw",
		"passwd":   "stale-passwd",
		"auth_str": "stale-auth",
	})
	if err := configuration.Write(cfg); err != nil {
		t.Fatal(err)
	}

	r := newTestAPIRouter()

	// Unnormalized pacUrl round-trip succeeds (no false 403) and deletes stale aliases.
	rec1 := doReq(r, http.MethodPost, "/proxies/p-pac", `{"pacUrl":"corp.local/wpad.dat","username":"bob","password":"fresh-password"}`)
	if rec1.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for unnormalized pacUrl round-trip, got %d: %s", rec1.Code, rec1.Body.String())
	}
	updated, err := configuration.GetProxy("p-pac")
	if err != nil {
		t.Fatal(err)
	}
	if updated["username"] != "bob" || updated["password"] != "fresh-password" {
		t.Fatalf("expected creds updated, got %+v", updated)
	}
	if _, exists := updated["passwd"]; exists {
		t.Fatalf("expected stale passwd alias deleted, got %+v", updated)
	}
	if _, exists := updated["auth_str"]; exists {
		t.Fatalf("expected stale auth_str alias deleted, got %+v", updated)
	}

	// Normalized form of same existing unnormalized pacUrl also succeeds.
	rec2 := doReq(r, http.MethodPost, "/proxies/p-pac", `{"pacUrl":"http://corp.local/wpad.dat","password":"second-password"}`)
	if rec2.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for normalized pacUrl matching unnormalized stored value, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// Changing pacUrl to a different host still returns 403.
	rec3 := doReq(r, http.MethodPost, "/proxies/p-pac", `{"pacUrl":"http://evil.example/wpad.dat","password":"pw"}`)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when tampering pacUrl, got %d: %s", rec3.Code, rec3.Body.String())
	}
}

func TestClearCredentialsBeforeExitUsesEffectivePrompt(t *testing.T) {
	// Case 1: policy has clearCredsOnLogoff=true and empty promptCredsOnLogin;
	// user config sets promptCredsOnLogin="login". effectivePrompt is "login",
	// so both password AND username must be cleared.
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"clearCredsOnLogoff":true}`, false)
	cfg, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Setting.PromptCredsOnLogin = "login"
	if err := configuration.Write(cfg); err != nil {
		t.Fatal(err)
	}
	clearCredentialsBeforeExit()
	after, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := after.Proxy[0]["username"].(string); u != "" {
		t.Fatalf("expected username cleared when effectivePrompt=login and clearCredsOnLogoff=true, got %q", u)
	}
	if p, _ := after.Proxy[0]["password"].(string); p != "" {
		t.Fatalf("expected password cleared, got %q", p)
	}

	// Case 2: policy has clearCredsOnLogoff=false and promptCredsOnLogin="login".
	// Same-session exit must preserve creds.
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"clearCredsOnLogoff":false,"promptCredsOnLogin":"login"}`, false)
	clearCredentialsBeforeExit()
	after2, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	if after2.Proxy[0]["username"] != "old" || after2.Proxy[0]["password"] != "oldpw" {
		t.Fatalf("expected creds preserved when clearCredsOnLogoff=false and effectivePrompt=login, got %+v", after2.Proxy[0])
	}
}

func TestClearCredentialsBeforeExitRespectsPromptAdmins(t *testing.T) {
	// Case 1: Admin with promptAdmins=false and local promptCredsOnLogin="off"
	// preserves credentials even when policy sets clearCredsOnLogoff=true & promptCredsOnLogin="always".
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"clearCredsOnLogoff":true,"promptCredsOnLogin":"always","promptAdmins":false}`, true)
	cfg, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Setting.PromptCredsOnLogin = "off"
	if err := configuration.Write(cfg); err != nil {
		t.Fatal(err)
	}
	clearCredentialsBeforeExit()
	afterAdminKeep, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	if afterAdminKeep.Proxy[0]["username"] != "old" || afterAdminKeep.Proxy[0]["password"] != "oldpw" {
		t.Fatalf("expected admin creds preserved when promptAdmins=false, got %+v", afterAdminKeep.Proxy[0])
	}

	// Case 2: Standard user with same policy (promptAdmins=false) IS wiped.
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"clearCredsOnLogoff":true,"promptCredsOnLogin":"always","promptAdmins":false}`, false)
	cfgStd, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	cfgStd.Setting.PromptCredsOnLogin = "off"
	if err := configuration.Write(cfgStd); err != nil {
		t.Fatal(err)
	}
	clearCredentialsBeforeExit()
	afterStd, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := afterStd.Proxy[0]["username"].(string); u != "" {
		t.Fatalf("expected standard user username cleared when promptAdmins=false, got %q", u)
	}
	if p, _ := afterStd.Proxy[0]["password"].(string); p != "" {
		t.Fatalf("expected standard user password cleared when promptAdmins=false, got %q", p)
	}

	// Case 3: Admin with promptAdmins=true IS wiped.
	setupPolicyRouteEnv(t, `{"version":1,"restrictStandardUsers":true,"clearCredsOnLogoff":true,"promptCredsOnLogin":"login","promptAdmins":true}`, true)
	cfgAdminWipe, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	cfgAdminWipe.Setting.PromptCredsOnLogin = "off"
	if err := configuration.Write(cfgAdminWipe); err != nil {
		t.Fatal(err)
	}
	clearCredentialsBeforeExit()
	afterAdminWipe, err := configuration.Read()
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := afterAdminWipe.Proxy[0]["username"].(string); u != "" {
		t.Fatalf("expected admin username cleared when promptAdmins=true, got %q", u)
	}
	if p, _ := afterAdminWipe.Proxy[0]["password"].(string); p != "" {
		t.Fatalf("expected admin password cleared when promptAdmins=true, got %q", p)
	}
}

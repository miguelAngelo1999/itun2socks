package configuration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/igoogolx/itun2socks/internal/policy"
)

func setupSeedTestEnv(t *testing.T) (homeDir, cfgPath, polPath, seedPath string) {
	t.Helper()
	root := t.TempDir()
	homeDir = filepath.Join(root, "home")
	if err := os.MkdirAll(homeDir, 0755); err != nil {
		t.Fatal(err)
	}
	cfgPath = filepath.Join(homeDir, "config.json")
	polPath = filepath.Join(root, "policy.json")
	seedPath = filepath.Join(root, "seed_config.json")

	prevCfg, _ := GetConfigFilePath()
	SetConfigFilePath(cfgPath)
	policy.SetPolicyPath(polPath)
	policy.SetSeedConfigPath(seedPath)

	t.Cleanup(func() {
		SetConfigFilePath(prevCfg)
		policy.SetPolicyPath("")
		policy.SetSeedConfigPath("")
	})
	return homeDir, cfgPath, polPath, seedPath
}

func TestStripProxyCredentialsScopesStrictly(t *testing.T) {
	in := []map[string]any{
		{"id": "p1", "type": "http", "server": "proxy.local", "port": 3128, "username": "alice", "password": "pw", "passwd": "p2", "auth_str": "a1"},
		{"id": "p2", "type": "SOCKS5", "server": "socks.local", "port": 1080, "username": "bob", "password": "pw2"},
		{"id": "p3", "type": "ss", "server": "ss.local", "port": 8388, "cipher": "aes-256-gcm", "password": "shared-server-secret"},
	}

	stripped := StripProxyCredentials(in, true)
	for _, field := range []string{"username", "password", "passwd", "auth_str"} {
		if _, ok := stripped[0][field]; ok {
			t.Errorf("http proxy still has %q", field)
		}
	}
	if _, ok := stripped[1]["username"]; ok {
		t.Errorf("socks5 proxy still has username")
	}
	if _, ok := stripped[1]["password"]; ok {
		t.Errorf("socks5 proxy still has password")
	}
	if stripped[2]["password"] != "shared-server-secret" {
		t.Errorf("ss proxy password should be preserved, got %v", stripped[2]["password"])
	}
	// Original slice must not be mutated
	if in[0]["password"] != "pw" || in[0]["username"] != "alice" {
		t.Errorf("original proxy map was mutated: %+v", in[0])
	}

	// stripUsernameForHttpSocks=false keeps username
	keepUser := StripProxyCredentials(in, false)
	if keepUser[0]["username"] != "alice" {
		t.Errorf("expected username preserved when stripUsernameForHttpSocks=false")
	}
	if _, ok := keepUser[0]["password"]; ok {
		t.Errorf("expected password removed even when stripUsernameForHttpSocks=false")
	}
}

func TestFirstRunSeedStripsCredsAndAppliesDefaultMode(t *testing.T) {
	homeDir, cfgPath, polPath, seedPath := setupSeedTestEnv(t)

	polJSON := `{"version":1,"restrictStandardUsers":true,"defaultMode":"mixed"}`
	if err := os.WriteFile(polPath, []byte(polJSON), 0644); err != nil {
		t.Fatal(err)
	}
	seedJSON := `{
		"proxy": [
			{"id":"corp-http","type":"http","name":"Corp","server":"10.0.0.10","port":3128,"username":"admin","password":"admin-password","passwd":"legacy","auth_str":"tok"},
			{"id":"corp-ss","type":"ss","name":"SS","server":"10.0.0.20","port":8388,"cipher":"aes-256-gcm","password":"ss-secret"}
		],
		"selected": {"proxy":"corp-http","rule":"custom_rules"},
		"setting": {"mode":"system","stack":"gvisor"}
	}`
	if err := os.WriteFile(seedPath, []byte(seedJSON), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}
	if cfg.Setting.Mode != "mixed" {
		t.Fatalf("expected policy defaultMode=mixed, got %q", cfg.Setting.Mode)
	}
	if len(cfg.Proxy) != 2 {
		t.Fatalf("expected 2 proxies, got %d", len(cfg.Proxy))
	}
	httpProxy := cfg.Proxy[0]
	for _, field := range []string{"username", "password", "passwd", "auth_str"} {
		if val, _ := httpProxy[field].(string); val != "" {
			t.Fatalf("seeded http proxy leaked %s=%q", field, val)
		}
	}
	if cfg.Proxy[1]["password"] != "ss-secret" {
		t.Fatalf("expected ss proxy secret preserved, got %v", cfg.Proxy[1]["password"])
	}
	shaBytes, err := os.ReadFile(filepath.Join(homeDir, "seed_applied.sha256"))
	if err != nil {
		t.Fatalf("expected seed_applied.sha256 to be written: %v", err)
	}
	if strings.TrimSpace(string(shaBytes)) != sha256Hex([]byte(seedJSON)) {
		t.Fatalf("seed_applied.sha256 mismatch")
	}
	if !fileExists(cfgPath) {
		t.Fatalf("expected config.json created")
	}
}

func TestSyncSeedIfUpdatedStripsOrPreservesBasedOnPromptPolicy(t *testing.T) {
	_, _, polPath, seedPath := setupSeedTestEnv(t)

	// Initial seed & config
	initial := Config{
		Proxy: []map[string]any{
			{"id": "p1", "type": "http", "name": "Old", "server": "10.0.0.1", "port": float64(3128), "username": "alice", "password": "secret"},
		},
		Rules: []string{"DOMAIN,old.example,DIRECT"},
	}
	initial.Selected.Proxy = "p1"
	initial.Selected.Rule = "custom_rules"
	initial.Setting.Mode = "tun"
	if err := Write(initial); err != nil {
		t.Fatal(err)
	}

	updatedSeed := `{
		"proxy": [
			{"id":"p1","type":"http","name":"Updated","server":"10.0.0.2","port":3128,"username":"admin","password":"admin-pw"},
			{"id":"p2","type":"socks5","name":"New","server":"10.0.0.3","port":1080,"username":"admin","password":"admin-pw2"}
		],
		"rules": ["DOMAIN,corp.example,PROXY"],
		"selected": {"proxy":"p2","rule":"proxy_all"},
		"setting": {"mode":"system","stack":"system","promptCredsOnLogin":"off"}
	}`
	if err := os.WriteFile(seedPath, []byte(updatedSeed), 0644); err != nil {
		t.Fatal(err)
	}

	// Case 1: policy promptCredsOnLogin="login" -> creds MUST be stripped even though seed has "off".
	if err := os.WriteFile(polPath, []byte(`{"version":1,"restrictStandardUsers":true,"promptCredsOnLogin":"login","defaultMode":"mixed"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncSeedIfUpdated(true); err != nil {
		t.Fatalf("SyncSeedIfUpdated(login) failed: %v", err)
	}
	cfg, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Proxy[0]["server"] != "10.0.0.2" {
		t.Fatalf("expected proxy server updated to 10.0.0.2, got %v", cfg.Proxy[0]["server"])
	}
	if u, _ := cfg.Proxy[0]["username"].(string); u != "" {
		t.Fatalf("expected username stripped when promptCredsOnLogin=login, got %q", u)
	}
	if p, _ := cfg.Proxy[0]["password"].(string); p != "" {
		t.Fatalf("expected password stripped when promptCredsOnLogin=login, got %q", p)
	}
	if cfg.Selected.Proxy != "p1" {
		t.Fatalf("expected existing valid selected proxy p1 kept, got %q", cfg.Selected.Proxy)
	}
	if cfg.Selected.Rule != "proxy_all" {
		t.Fatalf("expected selected.rule synced to proxy_all, got %q", cfg.Selected.Rule)
	}
	if cfg.Setting.Mode != "mixed" {
		t.Fatalf("expected policy defaultMode=mixed enforced, got %q", cfg.Setting.Mode)
	}

	// Case 2: user enters creds; policy switches to promptCredsOnLogin="off" and seed updates again -> creds preserved for matching ID.
	cfg.Proxy[0]["username"] = "alice"
	cfg.Proxy[0]["password"] = "alice-pw"
	cfg.Selected.Proxy = "deleted-id"
	if err := Write(cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(polPath, []byte(`{"version":1,"restrictStandardUsers":true,"promptCredsOnLogin":"off"}`), 0644); err != nil {
		t.Fatal(err)
	}
	updatedSeed2 := strings.ReplaceAll(updatedSeed, "10.0.0.2", "10.0.0.9")
	if err := os.WriteFile(seedPath, []byte(updatedSeed2), 0644); err != nil {
		t.Fatal(err)
	}
	if err := SyncSeedIfUpdated(true); err != nil {
		t.Fatalf("SyncSeedIfUpdated(off) failed: %v", err)
	}
	cfg2, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.Proxy[0]["server"] != "10.0.0.9" {
		t.Fatalf("expected server updated to 10.0.0.9, got %v", cfg2.Proxy[0]["server"])
	}
	if cfg2.Proxy[0]["username"] != "alice" || cfg2.Proxy[0]["password"] != "alice-pw" {
		t.Fatalf("expected creds preserved for matching ID when effective promptCredsOnLogin=off, got user=%v pw=%v", cfg2.Proxy[0]["username"], cfg2.Proxy[0]["password"])
	}
	if cfg2.Selected.Proxy != "p2" {
		t.Fatalf("expected stale selected.proxy reset to seed's p2, got %q", cfg2.Selected.Proxy)
	}
}

func TestClearHttpSocksCredentialsAndAtPath(t *testing.T) {
	_, cfgPath, _, _ := setupSeedTestEnv(t)

	cfg := Config{
		Proxy: []map[string]any{
			{"id": "h1", "type": "http", "server": "10.0.0.1", "port": float64(3128), "username": "alice", "password": "pw1", "passwd": "p2", "auth_str": "a1"},
			{"id": "s1", "type": "socks5", "server": "10.0.0.2", "port": float64(1080), "username": "bob", "password": "pw2"},
			{"id": "ss1", "type": "ss", "server": "10.0.0.3", "port": float64(8388), "cipher": "aes-256-gcm", "password": "ss-shared-password"},
		},
	}
	if err := Write(cfg); err != nil {
		t.Fatal(err)
	}

	// Clear passwords only (keep usernames)
	n, err := ClearHttpSocksCredentials(false)
	if err != nil {
		t.Fatalf("ClearHttpSocksCredentials(false) failed: %v", err)
	}
	if n != 2 {
		t.Fatalf("expected 2 proxies cleared, got %d", n)
	}
	after, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if after.Proxy[0]["username"] != "alice" || after.Proxy[1]["username"] != "bob" {
		t.Fatalf("expected usernames retained when clearUsername=false")
	}
	for _, field := range []string{"password", "passwd", "auth_str"} {
		if val, _ := after.Proxy[0][field].(string); val != "" {
			t.Fatalf("expected %s cleared on http proxy, got %q", field, val)
		}
	}
	if after.Proxy[2]["password"] != "ss-shared-password" {
		t.Fatalf("expected ss proxy password untouched, got %v", after.Proxy[2]["password"])
	}

	// Clear usernames too via ClearHttpSocksCredentialsAtPath (simulates service logoff wipe)
	n2, err := ClearHttpSocksCredentialsAtPath(cfgPath, true)
	if err != nil {
		t.Fatalf("ClearHttpSocksCredentialsAtPath(true) failed: %v", err)
	}
	if n2 != 2 {
		t.Fatalf("expected 2 proxies cleared for usernames, got %d", n2)
	}
	after2, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := after2.Proxy[0]["username"].(string); u != "" {
		t.Fatalf("expected username wiped on http proxy, got %q", u)
	}
	if u, _ := after2.Proxy[1]["username"].(string); u != "" {
		t.Fatalf("expected username wiped on socks5 proxy, got %q", u)
	}
	if after2.Proxy[2]["password"] != "ss-shared-password" {
		t.Fatalf("expected ss proxy password still untouched")
	}

	// Confirm raw JSON on disk has no residual encrypted password blobs for http/socks5.
	raw, _ := os.ReadFile(cfgPath)
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	proxies := doc["proxy"].([]any)
	h1 := proxies[0].(map[string]any)
	if _, exists := h1["password"]; exists {
		t.Fatalf("expected password key deleted from disk, got %v", h1)
	}
}

func TestShouldSuppressAutoStartHonorsMachinePolicy(t *testing.T) {
	_, _, polPath, _ := setupSeedTestEnv(t)
	if err := os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":"login"}`), 0644); err != nil {
		t.Fatal(err)
	}
	// User tries to bypass by setting "off" in config.json.
	if !ShouldSuppressAutoStartForCredsPrompt("off") {
		t.Fatalf("expected machine policy promptCredsOnLogin=login to override user 'off'")
	}
}

func TestShouldSuppressAutoStartForCredsPromptForSID(t *testing.T) {
	_, _, polPath, _ := setupSeedTestEnv(t)
	restoreAdmin := policy.SetAdminCheckOverride(func(sid string) bool {
		return sid == "S-ADMIN"
	})
	defer restoreAdmin()

	// promptAdmins omitted (default true) -> suppresses for both admin and standard.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":"login"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if !ShouldSuppressAutoStartForCredsPromptForSID("off", "S-STD") {
		t.Fatalf("expected standard user suppressed with promptAdmins default true")
	}
	if !ShouldSuppressAutoStartForCredsPromptForSID("off", "S-ADMIN") {
		t.Fatalf("expected admin suppressed with promptAdmins default true")
	}

	// promptAdmins=false -> standard still suppressed, admin uses local mode.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":"login","promptAdmins":false}`), 0644); err != nil {
		t.Fatal(err)
	}
	if !ShouldSuppressAutoStartForCredsPromptForSID("off", "S-STD") {
		t.Fatalf("expected standard user still suppressed with promptAdmins=false")
	}
	if ShouldSuppressAutoStartForCredsPromptForSID("off", "S-ADMIN") {
		t.Fatalf("expected admin NOT suppressed when promptAdmins=false and local mode is off")
	}
	if !ShouldSuppressAutoStartForCredsPromptForSID("always", "S-ADMIN") {
		t.Fatalf("expected admin suppressed when promptAdmins=false and local mode is always")
	}
}

func TestLoadSanitizedSeedConfigRequiresManagedPolicy(t *testing.T) {
	_, _, _, seedPath := setupSeedTestEnv(t)
	seedJSON := `{
		"proxy": [
			{"id":"corp-http","type":"http","name":"Corp","server":"10.0.0.10","port":3128}
		],
		"selected": {"proxy":"corp-http","rule":"custom_rules"},
		"setting": {"mode":"mixed"}
	}`
	if err := os.WriteFile(seedPath, []byte(seedJSON), 0644); err != nil {
		t.Fatal(err)
	}

	// policy.json intentionally does not exist (managed == false).
	if _, _, ok := loadSanitizedSeedConfig(); ok {
		t.Fatalf("expected loadSanitizedSeedConfig to return ok=false when policy.json is absent")
	}

	cfg, err := Read()
	if err != nil {
		t.Fatalf("Read() failed: %v", err)
	}
	for _, p := range cfg.Proxy {
		if p["id"] == "corp-http" {
			t.Fatalf("expected Read() not to seed from seed_config.json when policy.json is absent")
		}
	}
}

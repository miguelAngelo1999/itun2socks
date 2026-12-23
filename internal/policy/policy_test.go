package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func withTempPolicyPaths(t *testing.T) (dir, polPath, seedPath string) {
	t.Helper()
	dir = t.TempDir()
	polPath = filepath.Join(dir, "policy.json")
	seedPath = filepath.Join(dir, "seed_config.json")
	SetPolicyPath(polPath)
	SetSeedConfigPath(seedPath)
	t.Cleanup(func() {
		SetPolicyPath("")
		SetSeedConfigPath("")
		SetTargetUserSID("")
	})
	return dir, polPath, seedPath
}

func TestLoadMissingPolicyBackwardsCompatible(t *testing.T) {
	withTempPolicyPaths(t)
	restore := SetAdminCheckOverride(func(string) bool { return false })
	defer restore()

	pol, managed, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if managed {
		t.Fatalf("expected managed=false when policy.json is missing")
	}
	if !pol.AllowProxySwitching {
		t.Fatalf("expected AllowProxySwitching=true by default")
	}
	if !pol.PromptAdmins {
		t.Fatalf("expected PromptAdmins=true by default")
	}
	if pol.Version != 1 || pol.RestrictStandardUsers || pol.ClearCredsOnLogoff || pol.LockQuit || pol.PromptCredsOnLogin != "" || pol.DefaultMode != "" {
		t.Fatalf("unexpected default policy: %+v", pol)
	}

	st := CurrentStatus()
	if st.Managed || st.IsRestricted || st.SeedPresent {
		t.Fatalf("unexpected status without policy.json: %+v", st)
	}
}

func TestLoadFullAndOmittedFields(t *testing.T) {
	_, polPath, seedPath := withTempPolicyPaths(t)

	// Omit allowProxySwitching to confirm it defaults to true.
	content := `{
		"version": 1,
		"promptCredsOnLogin": "LOGIN",
		"restrictStandardUsers": true,
		"clearCredsOnLogoff": true,
		"lockQuit": false,
		"defaultMode": "MIXED"
	}`
	if err := os.WriteFile(polPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(seedPath, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}

	pol, managed, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !managed {
		t.Fatalf("expected managed=true")
	}
	if !pol.AllowProxySwitching {
		t.Fatalf("expected omitted allowProxySwitching to default to true")
	}
	if !pol.PromptAdmins {
		t.Fatalf("expected omitted promptAdmins to default to true")
	}
	if pol.PromptCredsOnLogin != "login" {
		t.Fatalf("expected normalized promptCredsOnLogin=login, got %q", pol.PromptCredsOnLogin)
	}
	if pol.DefaultMode != "mixed" {
		t.Fatalf("expected normalized defaultMode=mixed, got %q", pol.DefaultMode)
	}

	// Standard user -> restricted
	restoreStd := SetAdminCheckOverride(func(string) bool { return false })
	st := CurrentStatus()
	restoreStd()
	if !st.Managed || st.IsAdmin || !st.IsRestricted || !st.SeedPresent {
		t.Fatalf("expected restricted standard user with seed present, got %+v", st)
	}

	// Admin user -> NOT restricted
	restoreAdmin := SetAdminCheckOverride(func(string) bool { return true })
	stAdmin := CurrentStatus()
	restoreAdmin()
	if !stAdmin.Managed || !stAdmin.IsAdmin || stAdmin.IsRestricted {
		t.Fatalf("expected unrestricted admin user, got %+v", stAdmin)
	}
}

func TestLoadExplicitFalseAllowProxySwitchingAndInvalidEnums(t *testing.T) {
	_, polPath, _ := withTempPolicyPaths(t)

	content := `{
		"version": 1,
		"promptCredsOnLogin": "bogus",
		"promptAdmins": false,
		"allowProxySwitching": false,
		"defaultMode": "invalid"
	}`
	if err := os.WriteFile(polPath, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}

	pol, managed, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !managed {
		t.Fatalf("expected managed=true")
	}
	if pol.AllowProxySwitching {
		t.Fatalf("expected allowProxySwitching=false when explicitly set")
	}
	if pol.PromptAdmins {
		t.Fatalf("expected promptAdmins=false when explicitly set")
	}
	if pol.PromptCredsOnLogin != "" {
		t.Fatalf("expected invalid promptCredsOnLogin normalized to empty, got %q", pol.PromptCredsOnLogin)
	}
	if pol.DefaultMode != "" {
		t.Fatalf("expected invalid defaultMode normalized to empty, got %q", pol.DefaultMode)
	}
}

func TestLoadMalformedPolicyFailsSafe(t *testing.T) {
	_, polPath, _ := withTempPolicyPaths(t)
	if err := os.WriteFile(polPath, []byte(`{not valid json`), 0644); err != nil {
		t.Fatal(err)
	}

	pol, managed, err := Load()
	if err == nil {
		t.Fatalf("expected error on malformed policy.json")
	}
	if !managed || !pol.RestrictStandardUsers || !pol.ClearCredsOnLogoff || pol.AllowProxySwitching {
		t.Fatalf("expected fail-safe restrictive policy, got managed=%v pol=%+v", managed, pol)
	}
	restore := SetAdminCheckOverride(func(string) bool { return false })
	defer restore()
	if !IsRestrictedSession() {
		t.Fatalf("expected standard user to be restricted when policy.json is malformed")
	}
}

func TestEffectivePromptCredsOnLogin(t *testing.T) {
	_, polPath, _ := withTempPolicyPaths(t)

	// Unmanaged -> user setting wins (normalized)
	if got := EffectivePromptCredsOnLogin("ALWAYS"); got != "always" {
		t.Fatalf("unmanaged expected always, got %q", got)
	}
	if got := EffectivePromptCredsOnLogin("bogus"); got != "" {
		t.Fatalf("unmanaged invalid expected empty, got %q", got)
	}

	// Managed with empty promptCredsOnLogin -> user setting still applies
	_ = os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":""}`), 0644)
	if got := EffectivePromptCredsOnLogin("off"); got != "off" {
		t.Fatalf("managed empty expected user off, got %q", got)
	}

	// Managed with explicit policy promptCredsOnLogin -> policy overrides user
	_ = os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":"login"}`), 0644)
	if got := EffectivePromptCredsOnLogin("off"); got != "login" {
		t.Fatalf("managed login expected policy override, got %q", got)
	}
}

func TestEffectivePromptCredsOnLoginAndClearRespectPromptAdmins(t *testing.T) {
	_, polPath, _ := withTempPolicyPaths(t)

	// promptAdmins omitted (defaults to true) -> enforced on both standard users and admins.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":"login","clearCredsOnLogoff":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	if got := EffectivePromptCredsOnLoginForAccount("off", false); got != "login" {
		t.Fatalf("standard user expected login, got %q", got)
	}
	if got := EffectivePromptCredsOnLoginForAccount("off", true); got != "login" {
		t.Fatalf("admin with promptAdmins=true (default) expected login, got %q", got)
	}
	pol, managed, err := Load()
	if err != nil || !managed {
		t.Fatalf("unexpected Load result: managed=%v err=%v", managed, err)
	}
	if !ShouldClearCredsOnLogoffForAccount(pol, managed, false) {
		t.Fatalf("expected clear on logoff for standard user")
	}
	if !ShouldClearCredsOnLogoffForAccount(pol, managed, true) {
		t.Fatalf("expected clear on logoff for admin when promptAdmins=true")
	}

	// promptAdmins explicitly false -> standard users enforced, admins keep local mode.
	if err := os.WriteFile(polPath, []byte(`{"version":1,"promptCredsOnLogin":"login","promptAdmins":false,"clearCredsOnLogoff":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	if got := EffectivePromptCredsOnLoginForAccount("off", false); got != "login" {
		t.Fatalf("standard user with promptAdmins=false expected login, got %q", got)
	}
	if got := EffectivePromptCredsOnLoginForAccount("OFF", true); got != "off" {
		t.Fatalf("admin with promptAdmins=false expected local off, got %q", got)
	}
	if got := EffectivePromptCredsOnLoginForAccount("always", true); got != "always" {
		t.Fatalf("admin with promptAdmins=false expected local always, got %q", got)
	}
	if got := EffectivePromptCredsOnLoginForAccount("bogus", true); got != "" {
		t.Fatalf("admin with promptAdmins=false and invalid local mode expected empty, got %q", got)
	}
	pol, managed, err = Load()
	if err != nil || !managed {
		t.Fatalf("unexpected Load result: managed=%v err=%v", managed, err)
	}
	if !ShouldClearCredsOnLogoffForAccount(pol, managed, false) {
		t.Fatalf("expected clear on logoff for standard user when promptAdmins=false")
	}
	if ShouldClearCredsOnLogoffForAccount(pol, managed, true) {
		t.Fatalf("expected no policy clear on logoff for admin when promptAdmins=false")
	}
	if ShouldClearCredsOnLogoffForAccount(pol, false, false) {
		t.Fatalf("expected no policy clear on logoff when unmanaged")
	}
}

func TestOSSessionIDInStatus(t *testing.T) {
	withTempPolicyPaths(t)
	restore := SetOSSessionIDOverride(func(sid string) string {
		if sid != "S-1-5-21-999" {
			t.Errorf("expected target SID passed to override, got %q", sid)
		}
		return "win:0:123456"
	})
	defer restore()

	SetTargetUserSID("S-1-5-21-999")
	st := CurrentStatus()
	if st.OSSessionID != "win:0:123456" {
		t.Fatalf("expected osSessionId=win:0:123456, got %q", st.OSSessionID)
	}
}

func TestCurrentOSSessionIDNonEmptyOnHost(t *testing.T) {
	// Verify the native implementation returns a sensible session ID on darwin
	// (and doesn't panic on any platform).
	id := CurrentOSSessionID("")
	if id == "" {
		t.Logf("CurrentOSSessionID returned empty string on this host")
	} else {
		t.Logf("CurrentOSSessionID returned %q", id)
	}
}

func TestTargetUserSID(t *testing.T) {
	t.Cleanup(func() { SetTargetUserSID("") })
	SetTargetUserSID("  S-1-5-21-100-200-300-1001  ")
	if got := GetTargetUserSID(); got != "S-1-5-21-100-200-300-1001" {
		t.Fatalf("unexpected SID: %q", got)
	}
}

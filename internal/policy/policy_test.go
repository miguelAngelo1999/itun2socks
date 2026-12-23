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

func TestTargetUserSID(t *testing.T) {
	t.Cleanup(func() { SetTargetUserSID("") })
	SetTargetUserSID("  S-1-5-21-100-200-300-1001  ")
	if got := GetTargetUserSID(); got != "S-1-5-21-100-200-300-1001" {
		t.Fatalf("unexpected SID: %q", got)
	}
}

package sysproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnsureFirefoxPolicyFile_FreshCreation(t *testing.T) {
	installRoot := filepath.Join(t.TempDir(), "Firefox.app", "Contents", "Resources")
	if err := os.MkdirAll(installRoot, 0755); err != nil {
		t.Fatalf("mkdir installRoot: %v", err)
	}
	policyPath := filepath.Join(installRoot, "distribution", "policies.json")

	updated, err := ensureFirefoxEnterpriseRoots([]firefoxTarget{{
		installRoot: installRoot,
		policyPath:  policyPath,
	}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(updated) != 1 || updated[0] != policyPath {
		t.Fatalf("updated = %v, want [%s]", updated, policyPath)
	}

	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read created policies.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal policies.json: %v", err)
	}
	policies, ok := parsed["policies"].(map[string]any)
	if !ok {
		t.Fatalf("missing policies object: %#v", parsed)
	}
	certs, ok := policies["Certificates"].(map[string]any)
	if !ok {
		t.Fatalf("missing Certificates object: %#v", policies)
	}
	if got, ok := certs["ImportEnterpriseRoots"].(bool); !ok || !got {
		t.Fatalf("ImportEnterpriseRoots = %#v, want true", certs["ImportEnterpriseRoots"])
	}

	// Ensure no leftover temp files remain in distribution/
	entries, err := os.ReadDir(filepath.Dir(policyPath))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "policies.json" {
		t.Fatalf("unexpected files in distribution dir: %v", entries)
	}

	// On Unix, file must remain world-readable (not 0600 from os.CreateTemp)
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(policyPath)
		if err != nil {
			t.Fatalf("stat policies.json: %v", err)
		}
		if fi.Mode().Perm()&0444 != 0444 {
			t.Fatalf("mode = %o, want readable by all (0644)", fi.Mode().Perm())
		}
	}
}

func TestEnsureFirefoxPolicyFile_PreservesExistingPoliciesAndCertificates(t *testing.T) {
	installRoot := t.TempDir()
	policyPath := filepath.Join(installRoot, "distribution", "policies.json")
	if err := os.MkdirAll(filepath.Dir(policyPath), 0755); err != nil {
		t.Fatalf("mkdir distribution: %v", err)
	}

	initial := `{
  "_comment": "Corp IT baseline",
  "policies": {
    "DisableTelemetry": true,
    "Homepage": {
      "URL": "https://intranet.corp.example/?tab=home&org=eng",
      "Locked": true
    },
    "MaxConnections": 9007199254740993,
    "Certificates": {
      "Install": ["corp-root.crt", "corp-intermediate.crt"],
      "ImportEnterpriseRoots": false
    }
  }
}
`
	if err := os.WriteFile(policyPath, []byte(initial), 0644); err != nil {
		t.Fatalf("write initial policies.json: %v", err)
	}

	changed, err := ensureFirefoxPolicyFile(policyPath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true when ImportEnterpriseRoots was false")
	}

	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read updated policies.json: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "https://intranet.corp.example/?tab=home&org=eng") {
		t.Fatalf("existing URL with '&' was escaped or corrupted:\n%s", text)
	}
	if !strings.Contains(text, "9007199254740993") {
		t.Fatalf("large integer precision was lost:\n%s", text)
	}

	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal updated policies.json: %v", err)
	}
	if parsed["_comment"] != "Corp IT baseline" {
		t.Fatalf("_comment lost: %#v", parsed["_comment"])
	}
	policies := parsed["policies"].(map[string]any)
	if policies["DisableTelemetry"] != true {
		t.Fatalf("DisableTelemetry lost: %#v", policies["DisableTelemetry"])
	}
	homepage := policies["Homepage"].(map[string]any)
	if homepage["Locked"] != true {
		t.Fatalf("Homepage.Locked lost: %#v", homepage)
	}
	certs := policies["Certificates"].(map[string]any)
	if certs["ImportEnterpriseRoots"] != true {
		t.Fatalf("ImportEnterpriseRoots = %#v, want true", certs["ImportEnterpriseRoots"])
	}
	installList, ok := certs["Install"].([]any)
	if !ok || len(installList) != 2 || installList[0] != "corp-root.crt" || installList[1] != "corp-intermediate.crt" {
		t.Fatalf("Certificates.Install modified: %#v", certs["Install"])
	}
}

func TestEnsureFirefoxPolicyFile_UTF8BOM(t *testing.T) {
	policyPath := filepath.Join(t.TempDir(), "distribution", "policies.json")
	if err := os.MkdirAll(filepath.Dir(policyPath), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	bomJSON := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"policies":{"DisablePocket":true}}`)...)
	if err := os.WriteFile(policyPath, bomJSON, 0644); err != nil {
		t.Fatalf("write BOM policies.json: %v", err)
	}

	changed, err := ensureFirefoxPolicyFile(policyPath)
	if err != nil {
		t.Fatalf("unexpected error on UTF-8 BOM: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true")
	}

	raw, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	policies := parsed["policies"].(map[string]any)
	if policies["DisablePocket"] != true {
		t.Fatalf("DisablePocket lost: %#v", policies)
	}
	certs := policies["Certificates"].(map[string]any)
	if certs["ImportEnterpriseRoots"] != true {
		t.Fatalf("ImportEnterpriseRoots = %#v, want true", certs["ImportEnterpriseRoots"])
	}
}

func TestEnsureFirefoxPolicyFile_IdempotentWhenAlreadyTrue(t *testing.T) {
	installRoot := t.TempDir()
	policyPath := filepath.Join(installRoot, "distribution", "policies.json")
	if err := os.MkdirAll(filepath.Dir(policyPath), 0755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	// Custom compact formatting should remain byte-identical when already true.
	initial := `{"policies":{"Certificates":{"ImportEnterpriseRoots":true},"DisableAppUpdate":true}}`
	if err := os.WriteFile(policyPath, []byte(initial), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}
	past := time.Now().Add(-10 * time.Minute).Truncate(time.Second)
	if err := os.Chtimes(policyPath, past, past); err != nil {
		t.Fatalf("chtimes: %v", err)
	}

	updated, err := ensureFirefoxEnterpriseRoots([]firefoxTarget{{
		installRoot: installRoot,
		policyPath:  policyPath,
	}})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(updated) != 0 {
		t.Fatalf("expected no updates when already true, got %v", updated)
	}

	afterBytes, err := os.ReadFile(policyPath)
	if err != nil {
		t.Fatalf("read after: %v", err)
	}
	if string(afterBytes) != initial {
		t.Fatalf("file was rewritten despite already being true:\ngot:  %q\nwant: %q", string(afterBytes), initial)
	}
	fi, err := os.Stat(policyPath)
	if err != nil {
		t.Fatalf("stat after: %v", err)
	}
	if !fi.ModTime().Equal(past) {
		t.Fatalf("mtime changed on no-op: got %v, want %v", fi.ModTime(), past)
	}
}

func TestEnsureFirefoxPolicyFile_MalformedJSONSafety(t *testing.T) {
	cases := []struct {
		name    string
		content string
	}{
		{name: "truncated syntax", content: `{"policies": {`},
		{name: "empty file", content: ``},
		{name: "json null", content: `null`},
		{name: "json array", content: `["not-an-object"]`},
		{name: "trailing garbage", content: `{"policies":{}} trailing`},
		{name: "policies not object", content: `{"policies":"invalid"}`},
		{name: "policies null", content: `{"policies":null}`},
		{name: "certificates not object", content: `{"policies":{"Certificates":["bad"]}}`},
		{name: "certificates null", content: `{"policies":{"Certificates":null}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			policyPath := filepath.Join(t.TempDir(), "distribution", "policies.json")
			if err := os.MkdirAll(filepath.Dir(policyPath), 0755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(policyPath, []byte(tc.content), 0644); err != nil {
				t.Fatalf("write: %v", err)
			}

			changed, err := ensureFirefoxPolicyFile(policyPath)
			if err == nil {
				t.Fatalf("expected error for malformed input %q, got nil", tc.content)
			}
			if changed {
				t.Fatalf("expected changed=false on error")
			}

			after, readErr := os.ReadFile(policyPath)
			if readErr != nil {
				t.Fatalf("read after error: %v", readErr)
			}
			if string(after) != tc.content {
				t.Fatalf("malformed file was overwritten! got %q, want %q", string(after), tc.content)
			}
		})
	}
}

func TestEnsureFirefoxEnterpriseRoots_SkipsMissingAndContinuesOnError(t *testing.T) {
	base := t.TempDir()

	missingRoot := filepath.Join(base, "NotInstalled")
	missingPolicy := filepath.Join(missingRoot, "distribution", "policies.json")

	brokenRoot := filepath.Join(base, "BrokenFirefox")
	brokenPolicy := filepath.Join(brokenRoot, "distribution", "policies.json")
	if err := os.MkdirAll(filepath.Dir(brokenPolicy), 0755); err != nil {
		t.Fatalf("mkdir broken: %v", err)
	}
	if err := os.WriteFile(brokenPolicy, []byte("{corrupt"), 0644); err != nil {
		t.Fatalf("write broken: %v", err)
	}

	goodRoot := filepath.Join(base, "GoodFirefox")
	goodPolicy := filepath.Join(goodRoot, "distribution", "policies.json")
	if err := os.MkdirAll(goodRoot, 0755); err != nil {
		t.Fatalf("mkdir good: %v", err)
	}

	updated, err := ensureFirefoxEnterpriseRoots([]firefoxTarget{
		{installRoot: missingRoot, policyPath: missingPolicy},
		{installRoot: brokenRoot, policyPath: brokenPolicy},
		{installRoot: goodRoot, policyPath: goodPolicy},
	})
	if err == nil {
		t.Fatalf("expected error from broken policy file")
	}
	if len(updated) != 1 || updated[0] != goodPolicy {
		t.Fatalf("updated = %v, want [%s]", updated, goodPolicy)
	}
	if _, statErr := os.Stat(missingPolicy); !os.IsNotExist(statErr) {
		t.Fatalf("missing Firefox install should not have been created")
	}
}

func TestEnsureFirefoxEnterpriseRoots_PermissionDeniedNonFatal(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("chmod read-only directory test requires non-root Unix")
	}
	installRoot := filepath.Join(t.TempDir(), "ReadOnlyFirefox")
	if err := os.MkdirAll(installRoot, 0555); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	defer func() { _ = os.Chmod(installRoot, 0755) }()

	policyPath := filepath.Join(installRoot, "distribution", "policies.json")
	updated, err := ensureFirefoxEnterpriseRoots([]firefoxTarget{{
		installRoot: installRoot,
		policyPath:  policyPath,
	}})
	if err != nil {
		t.Fatalf("permission denied should be skipped non-fatally, got err: %v", err)
	}
	if len(updated) != 0 {
		t.Fatalf("expected no updated paths, got %v", updated)
	}
}

func TestFirefoxPolicyCandidates(t *testing.T) {
	darwinTargets := firefoxPolicyCandidates("darwin", func(string) string { return "" })
	var darwinPaths []string
	for _, tgt := range darwinTargets {
		darwinPaths = append(darwinPaths, tgt.policyPath)
	}
	wantDarwin := []string{
		"/Applications/Firefox.app/Contents/Resources/distribution/policies.json",
		"/Applications/Firefox Developer Edition.app/Contents/Resources/distribution/policies.json",
		"/Applications/Firefox ESR.app/Contents/Resources/distribution/policies.json",
	}
	for _, want := range wantDarwin {
		found := false
		for _, got := range darwinPaths {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("darwin candidates missing %q (got %v)", want, darwinPaths)
		}
	}

	winEnv := map[string]string{
		"ProgramFiles":      `D:\Apps64`,
		"ProgramFiles(x86)": `D:\Apps32`,
	}
	winTargets := firefoxPolicyCandidates("windows", func(k string) string { return winEnv[k] })
	var winPaths []string
	for _, tgt := range winTargets {
		winPaths = append(winPaths, tgt.policyPath)
	}
	wantWin := []string{
		`D:\Apps64\Mozilla Firefox\distribution\policies.json`,
		`D:\Apps32\Mozilla Firefox\distribution\policies.json`,
	}
	for _, want := range wantWin {
		found := false
		for _, got := range winPaths {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("windows candidates missing %q (got %v)", want, winPaths)
		}
	}

	// Default Windows fallback paths when env vars are unset
	winDefaultTargets := firefoxPolicyCandidates("windows", func(string) string { return "" })
	foundDefault64 := false
	foundDefault86 := false
	for _, tgt := range winDefaultTargets {
		if tgt.policyPath == `C:\Program Files\Mozilla Firefox\distribution\policies.json` {
			foundDefault64 = true
		}
		if tgt.policyPath == `C:\Program Files (x86)\Mozilla Firefox\distribution\policies.json` {
			foundDefault86 = true
		}
	}
	if !foundDefault64 || !foundDefault86 {
		t.Errorf("windows default candidates incomplete: %+v", winDefaultTargets)
	}

	// Deduplicates when ProgramFiles == ProgramFiles(x86)
	sameEnv := func(string) string { return `C:\Program Files` }
	dedupTargets := firefoxPolicyCandidates("windows", sameEnv)
	seen := map[string]bool{}
	for _, tgt := range dedupTargets {
		k := strings.ToLower(tgt.policyPath)
		if seen[k] {
			t.Errorf("duplicate windows candidate: %s", tgt.policyPath)
		}
		seen[k] = true
	}

	if got := firefoxPolicyCandidates("linux", func(string) string { return "" }); len(got) != 0 {
		t.Errorf("expected no linux candidates, got %v", got)
	}
}

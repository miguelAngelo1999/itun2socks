package sysproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/igoogolx/itun2socks/pkg/log"
)

type firefoxTarget struct {
	installRoot string
	policyPath  string
}

// EnsureFirefoxEnterpriseRoots safely enables Firefox's ImportEnterpriseRoots
// policy across installed Firefox variants so Firefox trusts the OS root store
// (both corporate proxy CAs and Lux's MITM Root CA).
//
// Existing policies.json files are parsed and deep-merged so only
// policies.Certificates.ImportEnterpriseRoots is set to true; all other
// corporate/user policies are preserved verbatim. Missing Firefox installations
// or read-only/unprivileged directories are skipped cleanly without failing.
func EnsureFirefoxEnterpriseRoots() (updated []string, err error) {
	return ensureFirefoxEnterpriseRoots(firefoxPolicyCandidates(runtime.GOOS, os.Getenv))
}

func firefoxPolicyCandidates(goos string, getenv func(string) string) []firefoxTarget {
	if getenv == nil {
		getenv = os.Getenv
	}
	switch goos {
	case "darwin":
		roots := []string{
			"/Applications/Firefox.app/Contents/Resources",
			"/Applications/Firefox Developer Edition.app/Contents/Resources",
			"/Applications/Firefox ESR.app/Contents/Resources",
			"/Applications/Firefox Nightly.app/Contents/Resources",
		}
		targets := make([]firefoxTarget, 0, len(roots))
		for _, root := range roots {
			targets = append(targets, firefoxTarget{
				installRoot: root,
				policyPath:  root + "/distribution/policies.json",
			})
		}
		return targets
	case "windows":
		pf := strings.TrimSpace(getenv("ProgramFiles"))
		if pf == "" {
			pf = `C:\Program Files`
		}
		pf86 := strings.TrimSpace(getenv("ProgramFiles(x86)"))
		if pf86 == "" {
			pf86 = `C:\Program Files (x86)`
		}
		seenBases := map[string]bool{}
		var bases []string
		for _, b := range []string{pf, pf86} {
			clean := strings.TrimRight(b, `\/`)
			if clean == "" {
				continue
			}
			key := strings.ToLower(clean)
			if seenBases[key] {
				continue
			}
			seenBases[key] = true
			bases = append(bases, clean)
		}
		appDirs := []string{
			"Mozilla Firefox",
			"Firefox Developer Edition",
			"Firefox Nightly",
		}
		var targets []firefoxTarget
		for _, base := range bases {
			for _, app := range appDirs {
				root := base + `\` + app
				targets = append(targets, firefoxTarget{
					installRoot: root,
					policyPath:  root + `\distribution\policies.json`,
				})
			}
		}
		return targets
	default:
		return nil
	}
}

func isNonFatalPolicyWriteErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "read-only file system") || strings.Contains(msg, "access is denied")
}

func ensureFirefoxEnterpriseRoots(targets []firefoxTarget) (updated []string, err error) {
	var errs []error
	for _, target := range targets {
		fi, statErr := os.Stat(target.installRoot)
		if statErr != nil || !fi.IsDir() {
			continue
		}
		changed, writeErr := ensureFirefoxPolicyFile(target.policyPath)
		if writeErr != nil {
			if isNonFatalPolicyWriteErr(writeErr) {
				log.Warnln("[sysproxy] skipping Firefox Enterprise Roots for %s (insufficient permissions): %v", target.policyPath, writeErr)
				continue
			}
			log.Warnln("[sysproxy] Firefox Enterprise Roots skipped for %s: %v", target.policyPath, writeErr)
			errs = append(errs, writeErr)
			continue
		}
		if changed {
			updated = append(updated, target.policyPath)
			log.Infoln("[sysproxy] enabled Firefox ImportEnterpriseRoots in %s", target.policyPath)
		}
	}
	return updated, errors.Join(errs...)
}

// ensureFirefoxPolicyFile ensures policies.Certificates.ImportEnterpriseRoots
// is set to true in policyPath while preserving all existing JSON keys.
// Returns changed=false when already set to true (no write performed).
func ensureFirefoxPolicyFile(policyPath string) (changed bool, err error) {
	var root map[string]any
	perm := os.FileMode(0644)

	raw, readErr := os.ReadFile(policyPath)
	if readErr != nil {
		if !errors.Is(readErr, os.ErrNotExist) {
			return false, readErr
		}
		root = map[string]any{}
	} else {
		if fi, statErr := os.Stat(policyPath); statErr == nil {
			perm = fi.Mode().Perm() | 0444
		}
		clean := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
		dec := json.NewDecoder(bytes.NewReader(clean))
		dec.UseNumber()
		if err := dec.Decode(&root); err != nil {
			return false, fmt.Errorf("malformed Firefox policies.json %s: %w", policyPath, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return false, fmt.Errorf("malformed Firefox policies.json %s: unexpected trailing content", policyPath)
		}
		if root == nil {
			return false, fmt.Errorf("malformed Firefox policies.json %s: top-level JSON must be an object", policyPath)
		}
	}

	var policies map[string]any
	if rawPolicies, exists := root["policies"]; !exists {
		policies = map[string]any{}
		root["policies"] = policies
	} else {
		var ok bool
		policies, ok = rawPolicies.(map[string]any)
		if !ok || policies == nil {
			return false, fmt.Errorf("malformed Firefox policies.json %s: \"policies\" must be a JSON object", policyPath)
		}
	}

	var certs map[string]any
	if rawCerts, exists := policies["Certificates"]; !exists {
		certs = map[string]any{}
		policies["Certificates"] = certs
	} else {
		var ok bool
		certs, ok = rawCerts.(map[string]any)
		if !ok || certs == nil {
			return false, fmt.Errorf("malformed Firefox policies.json %s: \"policies.Certificates\" must be a JSON object", policyPath)
		}
	}

	if existing, ok := certs["ImportEnterpriseRoots"].(bool); ok && existing {
		return false, nil
	}

	certs["ImportEnterpriseRoots"] = true

	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(root); err != nil {
		return false, fmt.Errorf("marshal Firefox policies.json %s: %w", policyPath, err)
	}

	if err := writeFileAtomic(policyPath, out.Bytes(), perm); err != nil {
		return false, err
	}
	return true, nil
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".policies.json.tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	_ = tmp.Sync()
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	success = true
	return nil
}

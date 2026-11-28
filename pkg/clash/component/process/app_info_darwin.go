//go:build darwin

package process

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	plistBundleIDRe   = regexp.MustCompile(`<key>CFBundleIdentifier</key>\s*<string>([^<]+)</string>`)
	plistBundleNameRe = regexp.MustCompile(`<key>CFBundleDisplayName</key>\s*<string>([^<]+)</string>|<key>CFBundleName</key>\s*<string>([^<]+)</string>`)
)

func resolveAppIdentityPlatform(procPath string) AppIdentity {
	id := AppIdentity{
		Name:  baseExecutableName(procPath),
		AppId: strings.ToLower(baseExecutableName(procPath)),
	}

	// Walk up to find enclosing *.app bundle (e.g. /Applications/Google Chrome.app/Contents/MacOS/Google Chrome).
	if idx := strings.Index(procPath, ".app/"); idx > 0 {
		appBundle := procPath[:idx+4]
		plistPath := filepath.Join(appBundle, "Contents", "Info.plist")
		if raw, err := os.ReadFile(plistPath); err == nil {
			text := string(raw)
			if strings.HasPrefix(text, "bplist") {
				// Convert binary plist via plutil once (result cached in appIdentityCache).
				ctx, cancel := context.WithTimeout(context.Background(), 1*time.Second)
				if xmlBytes, err := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "xml1", "-o", "-", plistPath).Output(); err == nil {
					text = string(xmlBytes)
				}
				cancel()
			}
			if m := plistBundleIDRe.FindStringSubmatch(text); len(m) > 1 && strings.TrimSpace(m[1]) != "" {
				id.AppId = strings.TrimSpace(m[1])
			}
			if m := plistBundleNameRe.FindStringSubmatch(text); len(m) > 2 {
				name := strings.TrimSpace(m[1])
				if name == "" {
					name = strings.TrimSpace(m[2])
				}
				if name != "" {
					id.Name = name
				}
			}
		}
		if team := lookupMacTeamID(appBundle); team != "" {
			id.Signer = team
		}
	} else if team := lookupMacTeamID(procPath); team != "" {
		id.Signer = team
	}

	return id
}

func lookupMacTeamID(target string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "-dv", target).CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "TeamIdentifier=") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "TeamIdentifier="))
			if val != "" && val != "not set" {
				return val
			}
		}
		if strings.HasPrefix(line, "Authority=Apple") {
			// Platform Apple binaries often have TeamIdentifier=not set; label them cleanly.
			if !strings.Contains(string(out), "TeamIdentifier=") || strings.Contains(string(out), "TeamIdentifier=not set") {
				return "Apple"
			}
		}
	}
	return ""
}

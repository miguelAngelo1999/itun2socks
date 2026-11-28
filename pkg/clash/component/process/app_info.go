package process

import (
	"path/filepath"
	"strings"
	"sync"
)

// AppIdentity describes the local application that originated a socket.
// Populated once per executable path and cached in memory for O(1) hot-path reads.
type AppIdentity struct {
	Name   string // Human-friendly app name (e.g. "Google Chrome", "Slack", "curl")
	AppId  string // macOS CFBundleIdentifier (e.g. "com.google.Chrome") or lowercase exe name
	Signer string // macOS Apple TeamIdentifier or Windows Authenticode signer when available
}

var appIdentityCache sync.Map // clean processPath (string) -> AppIdentity

// ResolveAppIdentity resolves (and caches) application metadata for processPath.
func ResolveAppIdentity(processPath string) AppIdentity {
	p := strings.TrimSpace(processPath)
	if p == "" {
		return AppIdentity{}
	}
	if cached, ok := appIdentityCache.Load(p); ok {
		return cached.(AppIdentity)
	}
	id := resolveAppIdentityPlatform(p)
	if id.Name == "" {
		id.Name = baseExecutableName(p)
	}
	if id.AppId == "" {
		id.AppId = strings.ToLower(baseExecutableName(p))
	}
	appIdentityCache.Store(p, id)
	return id
}

func baseExecutableName(p string) string {
	if idx := strings.LastIndexAny(p, `/\`); idx >= 0 && idx+1 < len(p) {
		return p[idx+1:]
	}
	return filepath.Base(p)
}

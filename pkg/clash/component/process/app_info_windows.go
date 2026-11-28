//go:build windows

package process

import (
	"strings"
)

func resolveAppIdentityPlatform(procPath string) AppIdentity {
	base := baseExecutableName(procPath)
	clean := strings.TrimSuffix(strings.TrimSuffix(base, ".exe"), ".EXE")
	if clean == "" {
		clean = base
	}
	return AppIdentity{
		Name:  clean,
		AppId: strings.ToLower(base),
	}
}

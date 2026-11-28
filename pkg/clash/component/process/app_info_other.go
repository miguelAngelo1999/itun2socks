//go:build !darwin && !windows

package process

import "strings"

func resolveAppIdentityPlatform(procPath string) AppIdentity {
	base := baseExecutableName(procPath)
	return AppIdentity{
		Name:  base,
		AppId: strings.ToLower(base),
	}
}

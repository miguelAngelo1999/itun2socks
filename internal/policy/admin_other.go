//go:build !windows && !darwin

package policy

import "os"

func isDesktopUserAdmin(_ string) bool {
	return os.Geteuid() == 0
}

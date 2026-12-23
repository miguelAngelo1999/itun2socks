//go:build !windows && !darwin

package policy

func currentOSSessionID(_ string) string {
	return ""
}

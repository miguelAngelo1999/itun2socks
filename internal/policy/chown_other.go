//go:build !darwin

package policy

// ChownToSudoUser is a no-op on non-macOS platforms.
func ChownToSudoUser(_ string) {}

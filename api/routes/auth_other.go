//go:build !windows

package routes

func verifyWindows(password string) (bool, string) {
	return false, "unsupported platform"
}

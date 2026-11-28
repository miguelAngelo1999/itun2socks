//go:build darwin

package oscompat

import (
	"runtime"
	"syscall"
)

func detectPlatform() Info {
	ver, err := syscall.Sysctl("kern.osproductversion")
	if err != nil {
		ver = ""
	}
	return ClassifyDarwin(ver, runtime.GOARCH)
}

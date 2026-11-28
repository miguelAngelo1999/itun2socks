//go:build windows

package oscompat

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type rtlOSVersionInfoW struct {
	dwOSVersionInfoSize uint32
	dwMajorVersion      uint32
	dwMinorVersion      uint32
	dwBuildNumber       uint32
	dwPlatformId        uint32
	szCSDVersion        [128]uint16
}

var (
	modNtdll          = windows.NewLazySystemDLL("ntdll.dll")
	procRtlGetVersion = modNtdll.NewProc("RtlGetVersion")
)

func detectPlatform() Info {
	var ver rtlOSVersionInfoW
	ver.dwOSVersionInfoSize = uint32(unsafe.Sizeof(ver))
	if procRtlGetVersion.Find() == nil {
		r, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&ver)))
		if r == 0 && ver.dwMajorVersion > 0 {
			return ClassifyWindows(
				int(ver.dwMajorVersion),
				int(ver.dwMinorVersion),
				int(ver.dwBuildNumber),
				runtime.GOARCH,
			)
		}
	}
	// Fallback to RtlGetNtVersionNumbers via x/sys/windows if needed.
	maj, min, build := windows.RtlGetNtVersionNumbers()
	if maj > 0 {
		return ClassifyWindows(int(maj), int(min), int(build&0xFFFF), runtime.GOARCH)
	}
	return ClassifyWindows(0, 0, 0, runtime.GOARCH)
}

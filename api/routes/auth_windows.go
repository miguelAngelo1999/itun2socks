//go:build windows

package routes

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modAdvapi32Auth = windows.NewLazySystemDLL("advapi32.dll")
	procLogonUserW  = modAdvapi32Auth.NewProc("LogonUserW")
)

const (
	logon32LogonInteractive = 2
	logon32ProviderDefault  = 0
)

// verifyWindows calls advapi32.dll!LogonUserW directly without spawning
// PowerShell/C# Add-Type (works identically on Windows 7 through Windows 11).
func verifyWindows(password string) (bool, string) {
	username := os.Getenv("USERNAME")
	if username == "" {
		return false, "cannot determine current user"
	}
	domain := os.Getenv("USERDOMAIN")

	userPtr, err := windows.UTF16PtrFromString(username)
	if err != nil {
		return false, err.Error()
	}
	var domainPtr *uint16
	if domain != "" {
		domainPtr, err = windows.UTF16PtrFromString(domain)
		if err != nil {
			return false, err.Error()
		}
	}
	passPtr, err := windows.UTF16PtrFromString(password)
	if err != nil {
		return false, err.Error()
	}

	var token windows.Handle
	r, _, _ := procLogonUserW.Call(
		uintptr(unsafe.Pointer(userPtr)),
		uintptr(unsafe.Pointer(domainPtr)),
		uintptr(unsafe.Pointer(passPtr)),
		uintptr(logon32LogonInteractive),
		uintptr(logon32ProviderDefault),
		uintptr(unsafe.Pointer(&token)),
	)
	if r == 0 {
		return false, ""
	}
	if token != 0 {
		_ = windows.CloseHandle(token)
	}
	return true, ""
}

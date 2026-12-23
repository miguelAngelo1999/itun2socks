//go:build windows

package policy

import (
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

type tokenStatistics struct {
	TokenID            windows.LUID
	AuthenticationID   windows.LUID
	ExpirationTime     int64
	TokenType          uint32
	ImpersonationLevel uint32
	DynamicCharged     uint32
	DynamicAvailable   uint32
	GroupCount         uint32
	PrivilegeCount     uint32
	ModifiedID         windows.LUID
}

func currentOSSessionID(userSID string) string {
	sidStr := strings.TrimSpace(userSID)
	if sidStr != "" {
		return osSessionIDViaWTSSession(sidStr)
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	return tokenAuthSessionID(tok)
}

func osSessionIDViaWTSSession(sidStr string) string {
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil || sessions == nil || count == 0 {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))

	list := unsafe.Slice(sessions, count)
	fallback := ""
	for _, s := range list {
		id := wtsSessionAuthID(s.SessionID, sidStr)
		if id == "" {
			continue
		}
		if s.State == windows.WTSActive {
			return id
		}
		if fallback == "" {
			fallback = id
		}
	}
	return fallback
}

func wtsSessionAuthID(sessionID uint32, sidStr string) string {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &tok); err != nil {
		return ""
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	if !strings.EqualFold(tu.User.Sid.String(), sidStr) {
		return ""
	}
	return tokenAuthSessionID(tok)
}

func tokenAuthSessionID(tok windows.Token) string {
	var stats tokenStatistics
	var outLen uint32
	if err := windows.GetTokenInformation(
		tok,
		windows.TokenStatistics,
		(*byte)(unsafe.Pointer(&stats)),
		uint32(unsafe.Sizeof(stats)),
		&outLen,
	); err != nil {
		return ""
	}
	return fmt.Sprintf("win:%d:%d", stats.AuthenticationID.HighPart, stats.AuthenticationID.LowPart)
}

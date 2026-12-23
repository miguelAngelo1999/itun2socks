//go:build windows

package policy

import (
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	lgIncludeIndirect         = 0x0001
	maxPreferredLength        = 0xFFFFFFFF
	tokenElevationTypeLimited = 3 // Win32 TOKEN_ELEVATION_TYPE.TokenElevationTypeLimited
)

var (
	modnetapi32               = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserGetLocalGroups = modnetapi32.NewProc("NetUserGetLocalGroups")
)

type localGroupUsersInfo0 struct {
	Name *uint16
}

func isDesktopUserAdmin(userSID string) bool {
	sidStr := strings.TrimSpace(userSID)
	if sidStr != "" {
		if strings.EqualFold(sidStr, "S-1-5-18") {
			return true
		}
		if isAdmin, found := isSIDAdminViaWTSSession(sidStr); found {
			return isAdmin
		}
		return isSIDInLocalAdmins(sidStr)
	}
	return isCurrentProcessUserAdmin()
}

// isSIDAdminViaWTSSession enumerates interactive WTS sessions to find the
// user's actual token and checks WinBuiltinAdministratorsSid membership
// (including the linked token when UAC limits a split admin token). This works
// 100% offline for Local, AD Domain, Microsoft Account, and Entra ID accounts
// across all Windows locales.
func isSIDAdminViaWTSSession(sidStr string) (isAdmin bool, found bool) {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false, false
	}

	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil || sessions == nil || count == 0 {
		return false, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))

	list := unsafe.Slice(sessions, count)
	for _, s := range list {
		if admin, matched := checkWTSSessionAdmin(s.SessionID, sidStr, adminSID); matched {
			return admin, true
		}
	}
	return false, false
}

func checkWTSSessionAdmin(sessionID uint32, sidStr string, adminSID *windows.SID) (isAdmin bool, matched bool) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &tok); err != nil {
		return false, false
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return false, false
	}
	if !strings.EqualFold(tu.User.Sid.String(), sidStr) {
		return false, false
	}
	return isTokenOrLinkedAdmin(tok, adminSID), true
}

func isTokenOrLinkedAdmin(tok windows.Token, adminSID *windows.SID) bool {
	if isPrimaryOrImpTokenMember(tok, adminSID) {
		return true
	}
	var elevType uint32
	var outLen uint32
	if err := windows.GetTokenInformation(tok, windows.TokenElevationType, (*byte)(unsafe.Pointer(&elevType)), uint32(unsafe.Sizeof(elevType)), &outLen); err != nil {
		return false
	}
	if elevType != tokenElevationTypeLimited {
		return false
	}
	linkedTok, err := tok.GetLinkedToken()
	if err != nil {
		return false
	}
	defer linkedTok.Close()

	return isPrimaryOrImpTokenMember(linkedTok, adminSID)
}

func isPrimaryOrImpTokenMember(tok windows.Token, adminSID *windows.SID) bool {
	// CheckTokenMembership requires an impersonation token; duplicate to
	// TokenImpersonation (SecurityIdentification) before checking.
	var impTok windows.Token
	if err := windows.DuplicateTokenEx(tok, windows.TOKEN_QUERY, nil, windows.SecurityIdentification, windows.TokenImpersonation, &impTok); err != nil {
		member, merr := tok.IsMember(adminSID)
		return merr == nil && member
	}
	defer impTok.Close()

	member, err := impTok.IsMember(adminSID)
	return err == nil && member
}

// isSIDInLocalAdmins checks whether the given Windows user SID belongs
// (directly or indirectly) to the local builtin Administrators group using a
// locale-independent SID lookup for the group name (so PT-BR "Administradores",
// EN-US "Administrators", etc. all work).
func isSIDInLocalAdmins(sidStr string) bool {
	if strings.EqualFold(sidStr, "S-1-5-18") {
		return true
	}
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return false
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil || account == "" {
		return false
	}

	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	adminGroupName, _, _, err := adminSID.LookupAccount("")
	if err != nil || adminGroupName == "" {
		return false
	}

	computerName := os.Getenv("COMPUTERNAME")
	candidates := make([]string, 0, 2)
	if domain != "" && !strings.EqualFold(domain, computerName) {
		candidates = append(candidates, domain+`\`+account)
	}
	candidates = append(candidates, account)

	for _, userName := range candidates {
		if userInLocalGroup(userName, adminGroupName) {
			return true
		}
	}
	return false
}

func userInLocalGroup(userName, targetGroup string) bool {
	userPtr, err := windows.UTF16PtrFromString(userName)
	if err != nil {
		return false
	}
	var (
		bufPtr       *byte
		entriesRead  uint32
		totalEntries uint32
	)
	ret, _, _ := procNetUserGetLocalGroups.Call(
		0, // local machine
		uintptr(unsafe.Pointer(userPtr)),
		0, // level 0: LOCALGROUP_USERS_INFO_0
		lgIncludeIndirect,
		uintptr(unsafe.Pointer(&bufPtr)),
		maxPreferredLength,
		uintptr(unsafe.Pointer(&entriesRead)),
		uintptr(unsafe.Pointer(&totalEntries)),
	)
	if bufPtr != nil {
		defer windows.NetApiBufferFree(bufPtr)
	}
	if ret != 0 || entriesRead == 0 || bufPtr == nil {
		return false
	}
	entries := unsafe.Slice((*localGroupUsersInfo0)(unsafe.Pointer(bufPtr)), entriesRead)
	for _, entry := range entries {
		if entry.Name == nil {
			continue
		}
		if strings.EqualFold(windows.UTF16PtrToString(entry.Name), targetGroup) {
			return true
		}
	}
	return false
}

// isCurrentProcessUserAdmin checks the current process token for membership in
// WinBuiltinAdministratorsSid. Under UAC, a non-elevated Admin runs with a
// TokenElevationTypeLimited token whose linked token carries the full admin
// group membership; we check that linked token so a non-elevated Admin is
// still recognized as Admin.
func isCurrentProcessUserAdmin() bool {
	adminSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	if member, err := windows.Token(0).IsMember(adminSID); err == nil && member {
		return true
	}

	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return false
	}
	defer tok.Close()

	return isTokenOrLinkedAdmin(tok, adminSID)
}

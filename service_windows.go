//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"

	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/internal/policy"
	"github.com/igoogolx/itun2socks/pkg/log"
)

const (
	luxWindowsServiceName = "LuxCoreService"
	luxServiceMetaDir     = `C:\ProgramData\LuxService`
	luxServicePrivateSub  = "private"
)

var (
	modkernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procWTSGetActiveConsoleSessionId  = modkernel32.NewProc("WTSGetActiveConsoleSessionId")
)

type wtsSessionNotification struct {
	cbSize    uint32
	sessionID uint32
}

type luxWindowsService struct {
	cancel context.CancelFunc
	sup    *coreServiceSupervisor
}

func (s *luxWindowsService) Execute(_ []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown | svc.AcceptSessionChange
	changes <- svc.Status{State: svc.StartPending}

	exePath, err := os.Executable()
	if err != nil {
		return false, 1
	}
	exeDir := filepath.Dir(exePath)
	// Prefer sibling lux_core.exe in the same admin-protected directory so
	// taskkill /IM lux_core.exe never terminates lux_service.exe. Fall back to
	// exePath itself if only a single binary exists.
	workerBin := filepath.Join(exeDir, "lux_core.exe")
	if _, statErr := os.Stat(workerBin); statErr != nil {
		workerBin = exePath
	}

	token, err := generateRandomTokenHex(32)
	if err != nil {
		return false, 2
	}

	ln, port, err := bindServiceListener(defaultServiceControlPort)
	if err != nil {
		return false, 3
	}

	sup, err := newCoreServiceSupervisor(workerBin, token, port, func(cmd *exec.Cmd) {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: 0x08000000, // CREATE_NO_WINDOW
		}
	})
	if err != nil {
		_ = ln.Close()
		return false, 4
	}
	privateDir := filepath.Join(luxServiceMetaDir, luxServicePrivateSub)
	bootPath := filepath.Join(privateDir, serviceBootFileName)
	legacyBootPath := filepath.Join(luxServiceMetaDir, serviceBootFileName)
	if err := ensurePrivateServiceDir(privateDir); err != nil {
		log.Warnln("[service] failed to secure private directory %s: %v (skipping legacy boot.json migration)", privateDir, err)
	} else {
		migrateAndRemoveLegacyBootConfig(legacyBootPath, bootPath, port)
	}

	sup.onWorkerStarted = func(req startCoreRequest) {
		if err := writeBootConfigAtomic(bootPath, req); err != nil {
			log.Warnln("[service] failed to write boot config %s: %v", bootPath, err)
		}
	}
	s.sup = sup

	metaPath := filepath.Join(luxServiceMetaDir, serviceMetadataFileName)
	_ = writeServiceMetadataAtomic(metaPath, serviceMetadata{
		Port:       port,
		Token:      token,
		CoreSHA256: sup.workerSHA256,
		Version:    constants.Version,
		PID:        os.Getpid(),
	})

	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go runServiceHTTPServer(ctx, sup, ln)

	changes <- svc.Status{State: svc.Running, Accepts: accepted}

	// If AutoLogon / fast logon completed while LuxCoreService was still in
	// StartPending, WTS_SESSION_LOGON was already missed. Check once right now
	// against the active console session's actual user SID.
	go tryPreStartOnLogon(sup, bootPath, port, activeConsoleSessionID())

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.SessionChange:
			switch c.EventType {
			case windows.WTS_SESSION_LOGON:
				sessionID := extractSessionID(c.EventData)
				go tryPreStartOnLogon(sup, bootPath, port, sessionID)
			case windows.WTS_SESSION_LOGOFF:
				// Capture active worker homeDir & userSID BEFORE stopping it.
				// Under Fast User Switching, ignore logoffs from a different user
				// so we never kill another user's active tunnel or wipe their creds.
				sessionID := extractSessionID(c.EventData)
				workerHomeDir, workerUserSID := sup.activeWorkerInfo()
				logoffSID := sessionUserSID(sessionID)
				if logoffSID != "" && workerUserSID != "" && !strings.EqualFold(logoffSID, workerUserSID) {
					log.Infoln("[service] ignoring WTS_SESSION_LOGOFF for session %d (sid=%s != worker sid=%s)", sessionID, logoffSID, workerUserSID)
					continue
				}
				go func(hd, sid string) {
					sup.stopWorker()
					wipeCredsOnLogoff(hd, sid)
				}(workerHomeDir, workerUserSID)
			}
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			cancel()
			sup.stopWorker()
			_ = os.Remove(metaPath)
			return false, 0
		}
	}
	return false, 0
}

func ensurePrivateServiceDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	// Reset inheritance and restrict strictly to SYSTEM (S-1-5-18) and
	// Administrators (S-1-5-32-544), explicitly removing Users (S-1-5-32-545).
	cmd := exec.Command("icacls", dir,
		"/inheritance:r",
		"/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
		"/remove:g", "*S-1-5-32-545",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("icacls %s failed: %v (%s)", dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func migrateAndRemoveLegacyBootConfig(legacyPath, privatePath string, controlPort int) {
	if _, err := os.Stat(legacyPath); err != nil {
		return
	}
	if _, err := os.Stat(privatePath); os.IsNotExist(err) {
		raw, rerr := os.ReadFile(legacyPath)
		if rerr != nil {
			log.Warnln("[service] failed to read legacy boot config %s: %v", legacyPath, rerr)
			return
		}
		var req startCoreRequest
		if json.Unmarshal(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}), &req) == nil && validateStartCoreRequest(req, controlPort) == nil {
			if werr := writeBootConfigAtomic(privatePath, req); werr != nil {
				log.Warnln("[service] failed to migrate legacy boot config to %s: %v", privatePath, werr)
				return
			}
		}
	}
	_ = os.Remove(legacyPath)
}

func writeBootConfigAtomic(path string, req startCoreRequest) error {
	if err := ensurePrivateServiceDir(filepath.Dir(path)); err != nil {
		return err
	}
	payload := startCoreRequest{
		HomeDir: filepath.Clean(req.HomeDir),
		Port:    req.Port,
		Secret:  req.Secret,
		UserSID: req.UserSID,
	}
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func extractSessionID(eventData uintptr) uint32 {
	if eventData == 0 {
		return 0xFFFFFFFF
	}
	notif := (*wtsSessionNotification)(unsafe.Pointer(eventData))
	return notif.sessionID
}

func activeConsoleSessionID() uint32 {
	r1, _, _ := procWTSGetActiveConsoleSessionId.Call()
	return uint32(r1)
}

func sessionUserSID(sessionID uint32) string {
	if sessionID == 0xFFFFFFFF {
		return ""
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sessionID, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil || tu == nil || tu.User.Sid == nil {
		return ""
	}
	return tu.User.Sid.String()
}

func wipeCredsOnLogoff(homeDir, userSID string) {
	if homeDir == "" {
		return
	}
	pol, managed, _ := policy.Load()
	isAdmin := policy.IsDesktopUserAdmin(userSID)
	cfgPath := filepath.Join(homeDir, "config.json")
	var cfgPrompt string
	if cfgBytes, err := os.ReadFile(cfgPath); err == nil {
		cfgBytes = bytes.TrimPrefix(cfgBytes, []byte{0xEF, 0xBB, 0xBF})
		var cfg struct {
			Setting struct {
				PromptCredsOnLogin string `json:"promptCredsOnLogin"`
			} `json:"setting"`
		}
		if json.Unmarshal(cfgBytes, &cfg) == nil {
			cfgPrompt = cfg.Setting.PromptCredsOnLogin
		}
	}
	effectivePrompt := policy.EffectivePromptCredsOnLoginForAccount(cfgPrompt, isAdmin)
	clearByPolicy := policy.ShouldClearCredsOnLogoffForAccount(pol, managed, isAdmin)
	clearByPrompt := effectivePrompt != "" && effectivePrompt != "off"
	if clearByPolicy || clearByPrompt {
		_, _ = configuration.ClearHttpSocksCredentialsAtPath(cfgPath, clearByPrompt)
	}
}

func tryPreStartOnLogon(sup *coreServiceSupervisor, bootPath string, controlPort int, sessionID uint32) {
	raw, err := os.ReadFile(bootPath)
	if err != nil {
		return
	}
	var req startCoreRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return
	}
	if err := validateStartCoreRequest(req, controlPort); err != nil {
		return
	}
	// Require a mounted user hive so WinINET/HKCU proxy writes never fall back
	// to HKEY_USERS\.DEFAULT.
	if req.UserSID == "" {
		return
	}
	// Verify the logging-on session's actual user SID matches boot.json so we
	// never pre-start another user's worker under Fast User Switching.
	sessionSID := sessionUserSID(sessionID)
	if sessionSID == "" || !strings.EqualFold(sessionSID, req.UserSID) {
		return
	}
	if k, err := registry.OpenKey(registry.USERS, req.UserSID, registry.QUERY_VALUE); err != nil {
		return
	} else {
		_ = k.Close()
	}

	// Only pre-start if the user has both autoLaunch and autoConnect enabled.
	cfgPath := filepath.Join(req.HomeDir, "config.json")
	cfgBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return
	}
	cfgBytes = bytes.TrimPrefix(cfgBytes, []byte{0xEF, 0xBB, 0xBF})
	var cfg struct {
		Setting struct {
			AutoLaunch         bool   `json:"autoLaunch"`
			AutoConnect        bool   `json:"autoConnect"`
			PromptCredsOnLogin string `json:"promptCredsOnLogin"`
		} `json:"setting"`
	}
	if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
		return
	}
	if !cfg.Setting.AutoLaunch || !cfg.Setting.AutoConnect {
		return
	}
	// Shared-computer guard: never pre-start the worker (which would run with
	// -auto_start and start the tunnel under the previous user's saved password)
	// when the UI must prompt for credentials on login. AutoStartOnBoot also
	// enforces this, but suppressing here avoids launching the worker at all.
	if configuration.ShouldSuppressAutoStartForCredsPromptForSID(cfg.Setting.PromptCredsOnLogin, req.UserSID) {
		return
	}

	// Ensure req.Port is currently free (or pick a free port if occupied).
	if !isLoopbackPortFree(req.Port) {
		if p, err := findFreeLoopbackPort(); err == nil && p != controlPort {
			req.Port = p
		}
	}
	req.AutoStart = true
	_, _, _ = sup.startWorker(req)
}

func isLoopbackPortFree(port int) bool {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func findFreeLoopbackPort() (int, error) {
	ln, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

func runWindowsService() error {
	return svc.Run(luxWindowsServiceName, &luxWindowsService{})
}

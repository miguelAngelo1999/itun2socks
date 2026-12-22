//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"

	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/constants"
)

const (
	luxWindowsServiceName = "LuxCoreService"
	luxServiceMetaDir     = `C:\ProgramData\LuxService`
)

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
	bootPath := filepath.Join(luxServiceMetaDir, serviceBootFileName)
	sup.onWorkerStarted = func(req startCoreRequest) {
		_ = writeBootConfigAtomic(bootPath, req)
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
	// (tryPreStartOnLogon verifies the user's HKEY_USERS\<SID> hive is mounted).
	go tryPreStartOnLogon(sup, bootPath, port)

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.SessionChange:
			switch c.EventType {
			case windows.WTS_SESSION_LOGON:
				go tryPreStartOnLogon(sup, bootPath, port)
			case windows.WTS_SESSION_LOGOFF:
				go sup.stopWorker()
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

func writeBootConfigAtomic(path string, req startCoreRequest) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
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

func tryPreStartOnLogon(sup *coreServiceSupervisor, bootPath string, controlPort int) {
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
	if configuration.ShouldSuppressAutoStartForCredsPrompt(cfg.Setting.PromptCredsOnLogin) {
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

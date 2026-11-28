//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	win7MutexName   = `Local\LuxWin7TraySingleton`
	runRegistryPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValueName    = `Lux`
)

type lockState struct {
	Port   int    `json:"port"`
	Secret string `json:"secret"`
	PID    int    `json:"pid"`
}

type appController struct {
	homeDir         string
	corePath        string
	port            int
	secret          string
	client          *http.Client
	mu              sync.Mutex
	coreCmd         *exec.Cmd
	quitting        bool
	connected       bool
	coreVersion     string
	availableUpdate *UpdateAvailable
	checkingUpdate  bool
	stopUpdateCh    chan struct{}
	stopUpdateOnce  sync.Once
}

func main() {
	isStartup := false
	for _, a := range os.Args[1:] {
		if strings.EqualFold(a, "--startup") || strings.EqualFold(a, "launch_from_startup") {
			isStartup = true
		}
	}

	homeDir := resolveHomeDir()
	_ = os.MkdirAll(homeDir, 0755)
	lockPath := filepath.Join(homeDir, "lux_win7.lock")

	// Single-instance guard: if already running, open its dashboard and exit.
	mutexPtr, _ := windows.UTF16PtrFromString(win7MutexName)
	hMutex, err := windows.CreateMutex(nil, false, mutexPtr)
	if err == windows.ERROR_ALREADY_EXISTS {
		if raw, rErr := os.ReadFile(lockPath); rErr == nil {
			var st lockState
			if json.Unmarshal(raw, &st) == nil && st.Port > 0 && st.Secret != "" {
				openURL(fmt.Sprintf("http://127.0.0.1:%d/legacy?token=%s", st.Port, st.Secret))
			}
		}
		if hMutex != 0 {
			_ = windows.CloseHandle(hMutex)
		}
		return
	}
	if hMutex != 0 {
		defer windows.CloseHandle(hMutex)
	}

	corePath := locateCoreBinary()
	if corePath == "" {
		showErrorBox("Lux", "Could not locate lux_core.exe next to lux_win7.exe.\nPlease reinstall Lux.")
		return
	}

	port, err := findFreePort(8000, 8999)
	if err != nil {
		showErrorBox("Lux", fmt.Sprintf("Could not find an available local port: %v", err))
		return
	}
	secret := randomSecret()

	ctrl := &appController{
		homeDir:      homeDir,
		corePath:     corePath,
		port:         port,
		secret:       secret,
		stopUpdateCh: make(chan struct{}),
		client: &http.Client{
			Timeout: 6 * time.Second,
			Transport: &http.Transport{
				Proxy: nil, // Never loop loopback API calls back through system proxy
			},
		},
	}

	if err := ctrl.startCore(); err != nil {
		showErrorBox("Lux", fmt.Sprintf("Failed to launch lux_core.exe:\n%v", err))
		return
	}

	// Write lock state so a second shortcut click opens this instance's dashboard.
	if b, err := json.Marshal(lockState{Port: port, Secret: secret, PID: os.Getpid()}); err == nil {
		_ = os.WriteFile(lockPath, b, 0600)
	}
	defer os.Remove(lockPath)

	if !ctrl.waitForCoreReady(15 * time.Second) {
		showErrorBox("Lux", "lux_core.exe did not respond in time on 127.0.0.1.")
		ctrl.shutdown()
		return
	}

	// Auto-connect if the user already has a proxy selected (or leave ready for setup).
	go ctrl.tryAutoConnectIfConfigured()

	// Watch core child process and respawn if it dies unexpectedly.
	go ctrl.superviseCore()

	// Check for appcast updates 10 seconds after startup and every 6 hours.
	go ctrl.startUpdateLoop()

	// Open browser dashboard immediately on interactive launch.
	if !isStartup {
		go func() {
			time.Sleep(350 * time.Millisecond)
			ctrl.openDashboard()
		}()
	}

	// Run Win32 tray message loop (blocks until Quit or Windows shutdown).
	runTrayLoop(ctrl)
	ctrl.shutdown()
}

func resolveHomeDir() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		if d, err := os.UserConfigDir(); err == nil {
			appData = d
		}
	}
	if appData == "" {
		appData = os.TempDir()
	}
	return filepath.Join(appData, "com.github.igoogolx", "lux", "1.0")
}

func locateCoreBinary() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	dir := filepath.Dir(exe)
	candidates := []string{
		filepath.Join(dir, "lux_core.exe"),
		filepath.Join(dir, "data", "flutter_assets", "assets", "bin", "lux_core.exe"),
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return ""
}

func findFreePort(start, end int) (int, error) {
	for p := start; p <= end; p++ {
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = ln.Close()
			return p, nil
		}
	}
	return 0, fmt.Errorf("no free port in %d-%d", start, end)
}

func randomSecret() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (c *appController) apiURL(path string) string {
	return fmt.Sprintf("http://127.0.0.1:%d%s", c.port, path)
}

func (c *appController) dashboardURL() string {
	return fmt.Sprintf("http://127.0.0.1:%d/legacy?token=%s", c.port, c.secret)
}

func (c *appController) startCore() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.quitting {
		return nil
	}
	cmd := exec.Command(
		c.corePath,
		fmt.Sprintf("-home_dir=%s", c.homeDir),
		fmt.Sprintf("-port=%d", c.port),
		fmt.Sprintf("-secret=%s", c.secret),
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	c.coreCmd = cmd
	return nil
}

func (c *appController) superviseCore() {
	for {
		c.mu.Lock()
		cmd := c.coreCmd
		quitting := c.quitting
		c.mu.Unlock()
		if quitting || cmd == nil {
			return
		}
		_ = cmd.Wait()

		c.mu.Lock()
		quitting = c.quitting
		c.mu.Unlock()
		if quitting {
			return
		}
		time.Sleep(1500 * time.Millisecond)
		_ = c.startCore()
		c.waitForCoreReady(10 * time.Second)
	}
}

func (c *appController) waitForCoreReady(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := c.client.Get(c.apiURL("/ping"))
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return true
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return false
}

func (c *appController) doAPI(method, path string, body any) ([]byte, int, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, c.apiURL(path), rdr)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.secret)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return data, resp.StatusCode, nil
}

func (c *appController) refreshConnected() bool {
	data, code, err := c.doAPI(http.MethodGet, "/manager/status", nil)
	if err != nil || code != http.StatusOK {
		return false
	}
	var st struct {
		IsStarted bool `json:"isStarted"`
	}
	if json.Unmarshal(data, &st) == nil {
		c.mu.Lock()
		c.connected = st.IsStarted
		c.mu.Unlock()
		return st.IsStarted
	}
	return false
}

func (c *appController) isConnected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.connected
}

func (c *appController) toggleConnect() {
	if c.refreshConnected() {
		_, _, _ = c.doAPI(http.MethodPost, "/manager/stop", nil)
	} else {
		_, _, _ = c.doAPI(http.MethodPost, "/manager/start", nil)
	}
	c.refreshConnected()
}

func (c *appController) tryAutoConnectIfConfigured() {
	data, code, err := c.doAPI(http.MethodGet, "/proxies", nil)
	if err != nil || code != http.StatusOK {
		return
	}
	var res struct {
		SelectedID string `json:"selectedId"`
	}
	if json.Unmarshal(data, &res) == nil && strings.TrimSpace(res.SelectedID) != "" {
		_, _, _ = c.doAPI(http.MethodPost, "/manager/start", nil)
		c.refreshConnected()
	}
}

func (c *appController) openDashboard() {
	openURL(c.dashboardURL())
}

func (c *appController) fetchCoreVersion() string {
	data, code, err := c.doAPI(http.MethodGet, "/version", nil)
	if err == nil && code == http.StatusOK {
		var res struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(data, &res) == nil && strings.TrimSpace(res.Version) != "" {
			v := strings.TrimSpace(res.Version)
			c.mu.Lock()
			c.coreVersion = v
			c.mu.Unlock()
			return v
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.coreVersion
}

func (c *appController) fetchLocalProxyAddr() string {
	data, code, err := c.doAPI(http.MethodGet, "/setting", nil)
	if err == nil && code == http.StatusOK {
		var res struct {
			Setting struct {
				LocalServer struct {
					Port int `json:"port"`
				} `json:"localServer"`
			} `json:"setting"`
		}
		if json.Unmarshal(data, &res) == nil && res.Setting.LocalServer.Port > 0 {
			return fmt.Sprintf("http://127.0.0.1:%d", res.Setting.LocalServer.Port)
		}
	}
	return DefaultLocalProxyAddr
}

func (c *appController) getAvailableUpdate() *UpdateAvailable {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.availableUpdate == nil {
		return nil
	}
	cp := *c.availableUpdate
	return &cp
}

func (c *appController) isCheckingUpdate() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.checkingUpdate
}

func (c *appController) openUpdateDownload() {
	target := ReleasesPageURL
	if upd := c.getAvailableUpdate(); upd != nil && isSafeHTTPURL(upd.DownloadURL) {
		target = upd.DownloadURL
	}
	openURL(target)
}

func (c *appController) startUpdateLoop() {
	initialTimer := time.NewTimer(10 * time.Second)
	defer initialTimer.Stop()
	select {
	case <-initialTimer.C:
		c.checkForUpdates(false)
	case <-c.stopUpdateCh:
		return
	}

	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			c.checkForUpdates(false)
		case <-c.stopUpdateCh:
			return
		}
	}
}

func (c *appController) checkForUpdates(interactive bool) {
	c.mu.Lock()
	if c.quitting || c.checkingUpdate {
		c.mu.Unlock()
		return
	}
	c.checkingUpdate = true
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		c.checkingUpdate = false
		c.mu.Unlock()
	}()

	curVer := c.fetchCoreVersion()
	if !isValidSemver(curVer) {
		if interactive {
			msg := fmt.Sprintf("Unable to determine current version (core reported %q).\n\nOpen %s in your browser?", curVer, ReleasesPageURL)
			if showYesNoBox("Lux", msg, 0x40) {
				openURL(ReleasesPageURL)
			}
		}
		return
	}

	connected := c.refreshConnected()
	proxyAddr := ""
	if connected {
		proxyAddr = c.fetchLocalProxyAddr()
	}
	urls := ResolveAppcastURLs(c.homeDir)
	upd, err := CheckForUpdateWithFallback(curVer, urls, connected, proxyAddr)
	if err != nil {
		if interactive {
			msg := fmt.Sprintf("Could not check for updates:\n%v\n\nOpen %s in your browser?", err, ReleasesPageURL)
			if showYesNoBox("Lux", msg, 0x30) {
				openURL(ReleasesPageURL)
			}
		}
		return
	}

	c.mu.Lock()
	c.availableUpdate = upd
	c.mu.Unlock()

	updateTrayTooltip(c)

	if interactive {
		if upd != nil {
			msg := fmt.Sprintf("Lux v%s is available (current: v%s).", upd.Version, upd.CurrentVersion)
			if upd.Notes != "" {
				msg += "\n\n" + upd.Notes
			}
			msg += "\n\nDownload the update now?"
			if showYesNoBox("Lux Update Available", msg, 0x40) {
				c.openUpdateDownload()
			}
		} else {
			cleanCur := strings.TrimPrefix(strings.TrimPrefix(curVer, "v"), "V")
			showInfoBox("Lux", fmt.Sprintf("You are up to date (Lux v%s).", cleanCur))
		}
	}
}

func (c *appController) shutdown() {
	c.mu.Lock()
	if c.quitting {
		c.mu.Unlock()
		return
	}
	c.quitting = true
	cmd := c.coreCmd
	c.mu.Unlock()

	c.stopUpdateOnce.Do(func() {
		if c.stopUpdateCh != nil {
			close(c.stopUpdateCh)
		}
	})

	// Ask lux_core to cleanly restore WinINET system proxy and exit.
	_, _, _ = c.doAPI(http.MethodPost, "/manager/stop", nil)
	_, _, _ = c.doAPI(http.MethodPost, "/manager/exit", nil)
	time.Sleep(400 * time.Millisecond)
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

func isAutoStartEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegistryPath, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetStringValue(runValueName)
	return err == nil && strings.TrimSpace(val) != ""
}

func toggleAutoStart() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, runRegistryPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	if val, _, err := k.GetStringValue(runValueName); err == nil && strings.TrimSpace(val) != "" {
		_ = k.DeleteValue(runValueName)
		return false
	}
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	_ = k.SetStringValue(runValueName, fmt.Sprintf(`"%s" --startup`, exe))
	return true
}

func openURL(u string) {
	verb, _ := windows.UTF16PtrFromString("open")
	target, _ := windows.UTF16PtrFromString(u)
	shell32 := windows.NewLazySystemDLL("shell32.dll")
	procShellExecute := shell32.NewProc("ShellExecuteW")
	_, _, _ = procShellExecute.Call(
		0,
		uintptr(unsafe.Pointer(verb)),
		uintptr(unsafe.Pointer(target)),
		0,
		0,
		1, // SW_SHOWNORMAL
	)
}

func showErrorBox(title, msg string) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(msg)
	u32 := windows.NewLazySystemDLL("user32.dll")
	mb := u32.NewProc("MessageBoxW")
	_, _, _ = mb.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), 0x10) // MB_ICONERROR
}

func showInfoBox(title, msg string) {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(msg)
	u32 := windows.NewLazySystemDLL("user32.dll")
	mb := u32.NewProc("MessageBoxW")
	_, _, _ = mb.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), 0x40) // MB_OK | MB_ICONINFORMATION
}

func showYesNoBox(title, msg string, icon uint32) bool {
	tPtr, _ := windows.UTF16PtrFromString(title)
	mPtr, _ := windows.UTF16PtrFromString(msg)
	u32 := windows.NewLazySystemDLL("user32.dll")
	mb := u32.NewProc("MessageBoxW")
	const mbYesNo = 0x04
	const idYes = 6
	r, _, _ := mb.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), uintptr(mbYesNo|icon))
	return r == idYes
}

//go:build windows

package main

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

//go:embed app_icon.ico
var embeddedAppIcon []byte

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	modShell32              = windows.NewLazySystemDLL("shell32.dll")
	modKernel32Tray         = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW         = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu      = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu         = modUser32.NewProc("DestroyMenu")
	procGetCursorPos        = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procLoadIconW           = modUser32.NewProc("LoadIconW")
	procCreateIconFromResEx = modUser32.NewProc("CreateIconFromResourceEx")
	procDestroyIcon         = modUser32.NewProc("DestroyIcon")
	procSetTimer            = modUser32.NewProc("SetTimer")
	procKillTimer           = modUser32.NewProc("KillTimer")
	procShellNotifyIconW    = modShell32.NewProc("Shell_NotifyIconW")
	procGetModuleHandleW    = modKernel32Tray.NewProc("GetModuleHandleW")
)

const (
	wmDestroy         = 0x0002
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmCommand         = 0x0111
	wmTimer           = 0x0113
	wmApp             = 0x8000
	wmTrayCallback    = wmApp + 1
	wmLButtonUp       = 0x0202
	wmLButtonDblClk   = 0x0203
	wmRButtonUp       = 0x0205

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfGrayed    = 0x00000001
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020

	menuIDStatus         = 1001
	menuIDDashboard      = 1002
	menuIDToggle         = 1003
	menuIDStartup        = 1004
	menuIDQuit           = 1005
	menuIDUpdateDownload = 1006
	menuIDCheckUpdate    = 1007

	timerIDStatus = 1
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type notifyIconDataW struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     uintptr
}

var (
	globalCtrl    *appController
	globalTrayMu  sync.Mutex
	globalTrayNID notifyIconDataW
	globalIcon    uintptr
)

// loadEmbeddedTrayIcon extracts the best 32x32 or 16x16 icon frame from the
// embedded .ico bytes using CreateIconFromResourceEx (available since Win98/Win7).
func loadEmbeddedTrayIcon() uintptr {
	data := embeddedAppIcon
	if len(data) >= 22 && binary.LittleEndian.Uint16(data[0:2]) == 0 && binary.LittleEndian.Uint16(data[2:4]) == 1 {
		count := int(binary.LittleEndian.Uint16(data[4:6]))
		bestIdx := -1
		bestScore := 1 << 30
		for i := 0; i < count; i++ {
			off := 6 + i*16
			if off+16 > len(data) {
				break
			}
			w := int(data[off])
			if w == 0 {
				w = 256
			}
			sz := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
			imgOff := int(binary.LittleEndian.Uint32(data[off+12 : off+16]))
			if sz <= 0 || imgOff+sz > len(data) {
				continue
			}
			diff := w - 32
			if diff < 0 {
				diff = -diff
			}
			if diff < bestScore {
				bestScore = diff
				bestIdx = i
			}
		}
		if bestIdx >= 0 {
			off := 6 + bestIdx*16
			sz := int(binary.LittleEndian.Uint32(data[off+8 : off+12]))
			imgOff := int(binary.LittleEndian.Uint32(data[off+12 : off+16]))
			frame := data[imgOff : imgOff+sz]
			h, _, _ := procCreateIconFromResEx.Call(
				uintptr(unsafe.Pointer(&frame[0])),
				uintptr(len(frame)),
				1,          // fIcon = TRUE
				0x00030000, // dwVer
				32,
				32,
				0,
			)
			if h != 0 {
				return h
			}
		}
	}
	h, _, _ := procLoadIconW.Call(0, 32512) // IDI_APPLICATION fallback
	return h
}

func setTrayTooltip(tip string) {
	u16, err := windows.UTF16FromString(tip)
	if err != nil {
		return
	}
	globalTrayMu.Lock()
	defer globalTrayMu.Unlock()
	if globalTrayNID.hWnd == 0 {
		return
	}
	for i := range globalTrayNID.szTip {
		globalTrayNID.szTip[i] = 0
	}
	copy(globalTrayNID.szTip[:len(globalTrayNID.szTip)-1], u16)
	globalTrayNID.uFlags = nifTip
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&globalTrayNID)))
}

func updateTrayTooltip(ctrl *appController) {
	if ctrl == nil {
		return
	}
	connected := ctrl.isConnected()
	upd := ctrl.getAvailableUpdate()
	switch {
	case connected && upd != nil && upd.Version != "":
		setTrayTooltip(fmt.Sprintf("Lux — Connected (Update v%s)", strings.TrimPrefix(upd.Version, "v")))
	case connected:
		setTrayTooltip("Lux — Connected (Legacy Windows)")
	case upd != nil && upd.Version != "":
		setTrayTooltip(fmt.Sprintf("Lux — Disconnected (Update v%s)", strings.TrimPrefix(upd.Version, "v")))
	default:
		setTrayTooltip("Lux — Disconnected (Legacy Windows)")
	}
}

func runTrayLoop(ctrl *appController) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	globalCtrl = ctrl
	hInst, _, _ := procGetModuleHandleW.Call(0)
	className, _ := windows.UTF16PtrFromString("LuxWin7TrayWindowClass")
	winTitle, _ := windows.UTF16PtrFromString("Lux")

	globalIcon = loadEmbeddedTrayIcon()
	if globalIcon != 0 {
		defer procDestroyIcon.Call(globalIcon)
	}

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(trayWndProc),
		hInstance:     hInst,
		hIcon:         globalIcon,
		hIconSm:       globalIcon,
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}

	globalTrayNID = notifyIconDataW{
		cbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		hWnd:             hwnd,
		uID:              1,
		uFlags:           nifMessage | nifIcon | nifTip,
		uCallbackMessage: wmTrayCallback,
		hIcon:            globalIcon,
	}
	u16, _ := windows.UTF16FromString("Lux (Legacy Windows)")
	copy(globalTrayNID.szTip[:len(globalTrayNID.szTip)-1], u16)

	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&globalTrayNID)))
	defer procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&globalTrayNID)))

	// Poll status every 4 seconds to keep tooltip accurate.
	_, _, _ = procSetTimer.Call(hwnd, timerIDStatus, 4000, 0)
	defer procKillTimer.Call(hwnd, timerIDStatus)

	var msg winMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func showTrayMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	connected := globalCtrl != nil && globalCtrl.refreshConnected()
	statusText := "Lux — Disconnected (Legacy Mode)"
	toggleText := "Connect"
	if connected {
		statusText = "Lux — Connected (Legacy Mode)"
		toggleText = "Disconnect"
	}

	appendMenuItem(hMenu, mfString|mfGrayed, menuIDStatus, statusText)
	appendMenuItem(hMenu, mfSeparator, 0, "")
	if globalCtrl != nil {
		if upd := globalCtrl.getAvailableUpdate(); upd != nil && upd.Version != "" {
			label := fmt.Sprintf("Update Available (v%s) — Download", strings.TrimPrefix(upd.Version, "v"))
			appendMenuItem(hMenu, mfString, menuIDUpdateDownload, label)
			appendMenuItem(hMenu, mfSeparator, 0, "")
		}
	}
	appendMenuItem(hMenu, mfString, menuIDDashboard, "Open Dashboard")
	appendMenuItem(hMenu, mfString, menuIDToggle, toggleText)
	appendMenuItem(hMenu, mfSeparator, 0, "")

	startFlags := uint32(mfString)
	if isAutoStartEnabled() {
		startFlags |= mfChecked
	}
	appendMenuItem(hMenu, startFlags, menuIDStartup, "Start with Windows")
	if globalCtrl != nil && globalCtrl.isCheckingUpdate() {
		appendMenuItem(hMenu, mfString|mfGrayed, menuIDCheckUpdate, "Checking for Updates...")
	} else {
		appendMenuItem(hMenu, mfString, menuIDCheckUpdate, "Check for Updates")
	}
	appendMenuItem(hMenu, mfSeparator, 0, "")
	appendMenuItem(hMenu, mfString, menuIDQuit, "Quit Lux")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	_, _, _ = procTrackPopupMenu.Call(
		hMenu,
		tpmRightButton|tpmBottomAlign,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(hwnd, 0, 0, 0)
}

func appendMenuItem(hMenu uintptr, flags uint32, id uintptr, text string) {
	if flags&mfSeparator != 0 {
		_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), 0, 0)
		return
	}
	p, _ := windows.UTF16PtrFromString(text)
	_, _, _ = procAppendMenuW.Call(hMenu, uintptr(flags), id, uintptr(unsafe.Pointer(p)))
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	switch msg {
	case wmTrayCallback:
		switch uint32(lParam) {
		case wmLButtonUp, wmLButtonDblClk:
			if globalCtrl != nil {
				go globalCtrl.openDashboard()
			}
		case wmRButtonUp:
			showTrayMenu(hwnd)
		}
		return 0

	case wmCommand:
		cmdID := int(wParam & 0xFFFF)
		switch cmdID {
		case menuIDDashboard:
			if globalCtrl != nil {
				go globalCtrl.openDashboard()
			}
		case menuIDToggle:
			if globalCtrl != nil {
				go func() {
					globalCtrl.toggleConnect()
					updateTrayTooltip(globalCtrl)
				}()
			}
		case menuIDUpdateDownload:
			if globalCtrl != nil {
				go globalCtrl.openUpdateDownload()
			}
		case menuIDCheckUpdate:
			if globalCtrl != nil {
				go globalCtrl.checkForUpdates(true)
			}
		case menuIDStartup:
			toggleAutoStart()
		case menuIDQuit:
			_, _, _ = procPostQuitMessage.Call(0)
		}
		return 0

	case wmTimer:
		if wParam == timerIDStatus && globalCtrl != nil {
			go func() {
				globalCtrl.refreshConnected()
				updateTrayTooltip(globalCtrl)
			}()
		}
		return 0

	case wmQueryEndSession:
		if globalCtrl != nil {
			globalCtrl.shutdown()
		}
		return 1

	case wmEndSession:
		if wParam != 0 {
			if globalCtrl != nil {
				globalCtrl.shutdown()
			}
			_, _, _ = procPostQuitMessage.Call(0)
		}
		return 0

	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

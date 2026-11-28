package oscompat

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// Info describes the host OS capabilities and automatic legacy compatibility
// adaptations applied by Lux at runtime.
type Info struct {
	GOOS              string   `json:"goos"`
	GOARCH            string   `json:"goarch"`
	OSName            string   `json:"osName"`
	OSVersion         string   `json:"osVersion"`
	Major             int      `json:"major"`
	Minor             int      `json:"minor"`
	Build             int      `json:"build"`
	IsLegacy          bool     `json:"isLegacy"`
	IsWindows7        bool     `json:"isWindows7"`
	SupportsUWP       bool     `json:"supportsUWP"`
	SupportsModernPS  bool     `json:"supportsModernPS"`
	DisableWindowBlur bool     `json:"disableWindowBlur"`
	UseLaunchAgent    bool     `json:"useLaunchAgent"`
	RecommendedMode   string   `json:"recommendedMode"`
	AutoAdaptedMode   string   `json:"autoAdaptedMode,omitempty"`
	AdaptationReasons []string `json:"adaptationReasons,omitempty"`
}

var (
	detectOnce        sync.Once
	baseInfo          Info
	adaptMu           sync.RWMutex
	autoAdaptedMode   string
	adaptationReasons []string
)

// Current returns the detected host OS compatibility info merged with any
// runtime mode adaptations (such as Wintun fallback to System Proxy mode).
func Current() Info {
	detectOnce.Do(func() {
		baseInfo = detectPlatform()
	})
	info := baseInfo
	if len(baseInfo.AdaptationReasons) > 0 {
		info.AdaptationReasons = append([]string(nil), baseInfo.AdaptationReasons...)
	}
	adaptMu.RLock()
	if autoAdaptedMode != "" {
		info.AutoAdaptedMode = autoAdaptedMode
	}
	for _, r := range adaptationReasons {
		info.AdaptationReasons = appendUniqueString(info.AdaptationReasons, r)
	}
	adaptMu.RUnlock()
	return info
}

// RecordModeAdaptation notes that Lux automatically switched to an alternate
// proxy mode (e.g., "system" when Wintun/TUN cannot load on Windows 7).
func RecordModeAdaptation(mode, reason string) {
	adaptMu.Lock()
	defer adaptMu.Unlock()
	autoAdaptedMode = mode
	if strings.TrimSpace(reason) != "" {
		adaptationReasons = appendUniqueString(adaptationReasons, reason)
	}
}

// ClearModeAdaptation resets transient mode fallback state before a fresh start.
func ClearModeAdaptation() {
	adaptMu.Lock()
	defer adaptMu.Unlock()
	autoAdaptedMode = ""
	adaptationReasons = nil
}

func appendUniqueString(list []string, item string) []string {
	for _, existing := range list {
		if existing == item {
			return list
		}
	}
	return append(list, item)
}

// ClassifyWindows produces Info from Windows major/minor/build numbers
// (exported for unit tests).
func ClassifyWindows(major, minor, build int, arch string) Info {
	info := Info{
		GOOS:             "windows",
		GOARCH:           arch,
		Major:            major,
		Minor:            minor,
		Build:            build,
		OSVersion:        fmt.Sprintf("%d.%d.%d", major, minor, build),
		RecommendedMode:  "mixed",
		SupportsUWP:      true,
		SupportsModernPS: true,
	}
	switch {
	case major == 6 && minor == 1:
		info.OSName = "Windows 7"
		info.IsLegacy = true
		info.IsWindows7 = true
		info.SupportsUWP = false
		info.SupportsModernPS = false
		info.RecommendedMode = "system"
		info.AdaptationReasons = []string{
			"Windows 7 detected: System Proxy mode recommended (Wintun TUN requires SHA-2 updates KB3033929/KB4474419)",
			"UWP/AppX loopback exemptions skipped (not present on Windows 7)",
			"Using certutil.exe and native Win32 crypto APIs for PowerShell 2.0 compatibility",
		}
	case major == 6 && minor == 2:
		info.OSName = "Windows 8"
		info.IsLegacy = true
		info.SupportsUWP = true
		info.SupportsModernPS = false
		info.RecommendedMode = "system"
		info.AdaptationReasons = []string{
			"Windows 8 detected: legacy compatibility mode enabled",
		}
	case major == 6 && minor == 3:
		info.OSName = "Windows 8.1"
		info.IsLegacy = true
		info.SupportsUWP = true
		info.SupportsModernPS = false
		info.RecommendedMode = "system"
		info.AdaptationReasons = []string{
			"Windows 8.1 detected: legacy compatibility mode enabled",
		}
	case major >= 10 && build >= 22000:
		info.OSName = "Windows 11"
	case major >= 10:
		info.OSName = "Windows 10"
	case major > 0:
		info.OSName = fmt.Sprintf("Windows %d.%d", major, minor)
		info.IsLegacy = major < 10
		if info.IsLegacy {
			info.SupportsUWP = false
			info.SupportsModernPS = false
			info.RecommendedMode = "system"
		}
	default:
		info.OSName = "Windows"
	}
	return info
}

// ClassifyDarwin produces Info from a macOS product version string like
// "11.7.10", "12.7.6", "15.3", "26.2" and GOARCH ("amd64" or "arm64").
func ClassifyDarwin(versionStr, arch string) Info {
	major, minor, patch := parseVersionTriple(versionStr)
	info := Info{
		GOOS:             "darwin",
		GOARCH:           arch,
		OSVersion:        strings.TrimSpace(versionStr),
		Major:            major,
		Minor:            minor,
		Build:            patch,
		RecommendedMode:  "mixed",
		SupportsUWP:      false,
		SupportsModernPS: false,
	}
	switch {
	case major == 10 && minor == 15:
		info.OSName = "macOS 10.15 Catalina"
	case major == 11:
		info.OSName = "macOS 11 Big Sur"
	case major == 12:
		info.OSName = "macOS 12 Monterey"
	case major == 13:
		info.OSName = "macOS 13 Ventura"
	case major == 14:
		info.OSName = "macOS 14 Sonoma"
	case major == 15:
		info.OSName = "macOS 15 Sequoia"
	case major >= 26:
		info.OSName = fmt.Sprintf("macOS %d Tahoe", major)
	case major > 0:
		info.OSName = fmt.Sprintf("macOS %d", major)
	default:
		info.OSName = "macOS"
	}

	isIntel := arch == "amd64"
	isOlderOS := major > 0 && major < 13
	info.IsLegacy = isOlderOS || isIntel
	info.DisableWindowBlur = isOlderOS || isIntel
	info.UseLaunchAgent = isOlderOS

	if isOlderOS {
		info.AdaptationReasons = append(info.AdaptationReasons,
			fmt.Sprintf("%s detected: using LaunchAgent plist for Launch at Login (SMAppService requires macOS 13+)", info.OSName))
	}
	if info.DisableWindowBlur {
		reason := "Older macOS / Intel Mac detected: window translucency disabled for smooth GPU performance"
		if !isOlderOS && isIntel {
			reason = "Intel Mac (x86_64) detected: window translucency disabled for smooth GPU performance"
		}
		info.AdaptationReasons = append(info.AdaptationReasons, reason)
	}
	return info
}

func parseVersionTriple(v string) (int, int, int) {
	parts := strings.Split(strings.TrimSpace(v), ".")
	var nums [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err == nil {
			nums[i] = n
		}
	}
	return nums[0], nums[1], nums[2]
}

// DefaultGoArch returns runtime.GOARCH for platform callers.
func DefaultGoArch() string {
	return runtime.GOARCH
}

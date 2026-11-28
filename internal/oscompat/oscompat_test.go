package oscompat

import "testing"

func TestClassifyWindows(t *testing.T) {
	win7 := ClassifyWindows(6, 1, 7601, "amd64")
	if !win7.IsLegacy || !win7.IsWindows7 {
		t.Fatalf("expected Win7 to be marked legacy & IsWindows7, got %+v", win7)
	}
	if win7.SupportsUWP || win7.SupportsModernPS {
		t.Fatalf("Win7 must not report UWP or ModernPS support: %+v", win7)
	}
	if win7.RecommendedMode != "system" {
		t.Fatalf("expected Win7 recommended mode 'system', got %q", win7.RecommendedMode)
	}

	win10 := ClassifyWindows(10, 0, 19045, "amd64")
	if win10.IsLegacy || win10.IsWindows7 || !win10.SupportsUWP || !win10.SupportsModernPS {
		t.Fatalf("unexpected Win10 classification: %+v", win10)
	}
	if win10.OSName != "Windows 10" || win10.RecommendedMode != "mixed" {
		t.Fatalf("unexpected Win10 name/mode: %+v", win10)
	}

	win11 := ClassifyWindows(10, 0, 26100, "amd64")
	if win11.OSName != "Windows 11" || win11.IsLegacy {
		t.Fatalf("unexpected Win11 classification: %+v", win11)
	}
}

func TestClassifyDarwin(t *testing.T) {
	bigSur := ClassifyDarwin("11.7.10", "amd64")
	if !bigSur.IsLegacy || !bigSur.DisableWindowBlur || !bigSur.UseLaunchAgent {
		t.Fatalf("expected macOS 11 Big Sur to enable legacy adaptations: %+v", bigSur)
	}
	if bigSur.OSName != "macOS 11 Big Sur" {
		t.Fatalf("unexpected name: %q", bigSur.OSName)
	}

	monterey := ClassifyDarwin("12.7.6", "amd64")
	if !monterey.IsLegacy || !monterey.DisableWindowBlur || !monterey.UseLaunchAgent {
		t.Fatalf("expected macOS 12 Monterey to enable legacy adaptations: %+v", monterey)
	}

	sequoiaIntel := ClassifyDarwin("15.3", "amd64")
	if !sequoiaIntel.DisableWindowBlur || sequoiaIntel.UseLaunchAgent {
		t.Fatalf("expected Intel macOS 15 to disable blur but use SMAppService: %+v", sequoiaIntel)
	}

	tahoeArm := ClassifyDarwin("26.2", "arm64")
	if tahoeArm.IsLegacy || tahoeArm.DisableWindowBlur || tahoeArm.UseLaunchAgent {
		t.Fatalf("expected Apple Silicon macOS 26 to have no legacy restrictions: %+v", tahoeArm)
	}
}

func TestModeAdaptationRecording(t *testing.T) {
	ClearModeAdaptation()
	RecordModeAdaptation("system", "Wintun unavailable")
	info := Current()
	if info.AutoAdaptedMode != "system" {
		t.Fatalf("expected AutoAdaptedMode=system, got %q", info.AutoAdaptedMode)
	}
	ClearModeAdaptation()
	info = Current()
	if info.AutoAdaptedMode != "" {
		t.Fatalf("expected cleared AutoAdaptedMode, got %q", info.AutoAdaptedMode)
	}
}

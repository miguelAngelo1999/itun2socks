package routes

import (
	"path/filepath"
	"testing"

	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/manager"
)

// writeAutoStartConfig persists a minimal config with AutoConnect enabled and
// the given promptCredsOnLogin mode, pointing configuration at a temp file.
func writeAutoStartConfig(t *testing.T, promptMode string) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.json")
	configuration.SetConfigFilePath(cfgPath)

	var cfg configuration.Config
	cfg.Setting.Mode = "system" // avoid elevation gate so the only early return under test is the creds-prompt guard
	cfg.Setting.AutoConnect = true
	cfg.Setting.AutoLaunch = true
	cfg.Setting.PromptCredsOnLogin = promptMode
	if err := configuration.Write(cfg); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

// TestAutoStartOnBootSuppressedByCredsPrompt verifies that AutoStartOnBoot does
// not start the tunnel when promptCredsOnLogin requires a sign-in, so traffic
// never leaks under the previous user's saved password at boot/login.
func TestAutoStartOnBootSuppressedByCredsPrompt(t *testing.T) {
	if manager.GetIsStarted() {
		t.Skip("manager already started by another test; cannot assert suppression")
	}
	for _, mode := range []string{"login", "always", "LOGIN"} {
		t.Run(mode, func(t *testing.T) {
			writeAutoStartConfig(t, mode)
			AutoStartOnBoot()
			if manager.GetIsStarted() {
				t.Fatalf("AutoStartOnBoot started the tunnel despite promptCredsOnLogin=%q", mode)
			}
		})
	}
}

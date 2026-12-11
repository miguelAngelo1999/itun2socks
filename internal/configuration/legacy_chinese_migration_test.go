package configuration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMigrateLegacyChineseConfig(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	origPath, _ := GetConfigFilePath()
	SetConfigFilePath(cfgPath)
	t.Cleanup(func() { SetConfigFilePath(origPath) })

	legacyJSON := `{
  "proxy": [],
  "rules": ["DOMAIN-SUFFIX,intranet.corp,DIRECT"],
  "selected": {
    "proxy": "",
    "rule": "bypass_cn"
  },
  "selectedRuleset": "proxy_gfw",
  "setting": {
    "mode": "mixed",
    "stack": "system",
    "dns": {
      "server": {
        "boost": ["tcp://114.114.114.114:53", "tcp://119.29.29.29:53", "system://auto"],
        "local": ["tcp://114.114.114.114:53", "system://auto"],
        "remote": ["tcp://114.114.114.114:53", "tcp://1.1.1.1:53"]
      }
    }
  }
}`
	require.NoError(t, os.WriteFile(cfgPath, []byte(legacyJSON), 0o600))
	require.NoError(t, MigrateLegacyChineseConfig())

	cfg, err := Read()
	require.NoError(t, err)
	assert.Equal(t, []string{"system://auto"}, cfg.Setting.Dns.Server.Local)
	assert.Equal(t, "system://auto", cfg.Setting.Dns.Server.Boost[0])
	assert.NotContains(t, cfg.Setting.Dns.Server.Boost, "tcp://114.114.114.114:53")
	assert.NotContains(t, cfg.Setting.Dns.Server.Boost, "tcp://119.29.29.29:53")
	assert.Equal(t, []string{"tcp://1.1.1.1:53"}, cfg.Setting.Dns.Server.Remote)
	assert.Equal(t, "custom_rules", cfg.Selected.Rule)
	assert.Equal(t, "custom_rules", cfg.SelectedRuleset)
}

func TestMigrateLegacyChineseConfig_NoCustomRulesFallsBackToCustomRules(t *testing.T) {
	c := &Config{}
	c.Selected.Rule = "proxy_gfw"
	c.Setting.Dns.Server.Boost = []string{"tcp://114.114.114.114:53", "tcp://119.29.29.29:53"}
	c.Setting.Dns.Server.Local = []string{"tcp://114.114.114.114:53"}

	changed := sanitizeLegacyChineseConfig(c)
	assert.True(t, changed)
	// custom_rules is now the default mode even when the user has no custom rules.
	assert.Equal(t, "custom_rules", c.Selected.Rule)
	assert.Equal(t, []string{"system://auto", "tcp://1.1.1.1:53", "tcp://8.8.8.8:53"}, c.Setting.Dns.Server.Boost)
	assert.Equal(t, []string{"system://auto"}, c.Setting.Dns.Server.Local)
	assert.Equal(t, []string{"tcp://1.1.1.1:53", "tcp://8.8.8.8:53"}, c.Setting.Dns.Server.Remote)
}

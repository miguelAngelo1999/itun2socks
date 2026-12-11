package configuration

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDefaultConfigRuleIsCustomRules pins the shipped default routing mode to
// custom_rules ("Regras Personalizadas"). custom_rules honors every
// user-authored rule — including PROXY/named-proxy — so an explicit Rules-page
// rule can always override a proxy's PAC verdict, while its built-in set stays
// identical to proxy_all.
func TestDefaultConfigRuleIsCustomRules(t *testing.T) {
	var c Config
	require.NoError(t, json.Unmarshal(defaultConfigContent, &c))
	assert.Equal(t, "custom_rules", c.Selected.Rule,
		"shipped default selected.rule must be custom_rules")
}

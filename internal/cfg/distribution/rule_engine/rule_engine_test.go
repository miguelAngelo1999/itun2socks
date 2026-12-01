package rule_engine

import (
	"testing"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/stretchr/testify/assert"
)

var LAN_IP = "192.168.1.10"
var PUBLIC_IP = "8.8.8.8"
var PUBLIC_DOMAIN = "google.com"

func TestGetRuleIds_NoChineseOrGFWRulesets(t *testing.T) {
	ids, err := GetRuleIds()
	assert.NoError(t, err)
	assert.Equal(t, []string{"proxy_all", "custom_rules", "bypass_except_proxy", "bypass_all"}, ids)
	assert.NotContains(t, ids, "bypass_cn")
	assert.NotContains(t, ids, "proxy_gfw")
}

func TestProxyAll(t *testing.T) {
	engine, err := New("proxy_all", []string{})
	assert.NoError(t, err)

	// LAN IP -> DIRECT
	lanRes, err := engine.Match(LAN_IP, constants.IpRuleTypes)
	assert.NoError(t, err)
	assert.Equal(t, constants.PolicyDirect, lanRes.GetPolicy())

	// Public IP/domain -> not found (falls through to PROXY)
	_, err = engine.Match(PUBLIC_IP, constants.IpRuleTypes)
	assert.Equal(t, ErrNotFound, err)

	_, err = engine.Match(PUBLIC_DOMAIN, constants.DomainRuleTypes)
	assert.Equal(t, ErrNotFound, err)
}

func TestBypassAll(t *testing.T) {
	engine, err := New("bypass_all", []string{})
	assert.NoError(t, err)

	lanRes, err := engine.Match(LAN_IP, constants.IpRuleTypes)
	assert.NoError(t, err)
	assert.Equal(t, constants.PolicyDirect, lanRes.GetPolicy())

	pubIpRes, err := engine.Match(PUBLIC_IP, constants.IpRuleTypes)
	assert.NoError(t, err)
	assert.Equal(t, constants.PolicyDirect, pubIpRes.GetPolicy())

	pubDomRes, err := engine.Match(PUBLIC_DOMAIN, constants.DomainRuleTypes)
	assert.NoError(t, err)
	assert.Equal(t, constants.PolicyDirect, pubDomRes.GetPolicy())
}

func TestCustomRulesAndLegacyFallback(t *testing.T) {
	extra := []string{
		"DOMAIN-SUFFIX,internal.corp,DIRECT",
		"DOMAIN-SUFFIX,ads.example.com,REJECT",
	}
	for _, ruleset := range []string{"custom_rules", "bypass_cn", "proxy_gfw"} {
		engine, err := New(ruleset, extra)
		assert.NoError(t, err, "ruleset=%s", ruleset)

		directRes, err := engine.Match("portal.internal.corp", constants.DomainRuleTypes)
		assert.NoError(t, err)
		assert.Equal(t, constants.PolicyDirect, directRes.GetPolicy())

		rejectRes, err := engine.Match("track.ads.example.com", constants.DomainRuleTypes)
		assert.NoError(t, err)
		assert.Equal(t, constants.PolicyReject, rejectRes.GetPolicy())

		_, err = engine.Match(PUBLIC_DOMAIN, constants.DomainRuleTypes)
		assert.Equal(t, ErrNotFound, err)
	}
}

package rule_engine

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/igoogolx/itun2socks/internal/constants"
)

type Domain struct {
	userAuthored
	RuleType constants.RuleType `json:"ruleType"`
	Payload  string             `json:"payload"`
	Policy   constants.Policy   `json:"policy"`
}

func (d Domain) GetPolicy() constants.Policy {
	return d.Policy
}

func (d Domain) Type() constants.RuleType {
	return d.RuleType
}

func (d Domain) Match(value string) bool {
	return isContainsDomain(d.RuleType, d.Payload, value)
}

func (d Domain) Value() string {
	return d.Payload
}

func (d Domain) Valid() bool {
	return len(d.Payload) != 0
}

// NormalizeDomainPayload cleans common user-pasted URL forms for DOMAIN and
// DOMAIN-SUFFIX rules (e.g. "https://congregatio.info/login" -> "congregatio.info",
// "*.congregatio.info" -> "congregatio.info").
func NormalizeDomainPayload(ruleType constants.RuleType, raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ruleType != constants.RuleDomain && ruleType != constants.RuleDomainSuffix {
		return s
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			s = u.Hostname()
		}
	} else {
		if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
			s = s[:idx]
		}
		if host, _, err := net.SplitHostPort(s); err == nil && host != "" {
			s = host
		}
	}
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if ruleType == constants.RuleDomainSuffix {
		s = strings.TrimPrefix(s, "*.")
		s = strings.TrimPrefix(s, ".")
	}
	return s
}

func NewDomainRule(ruleType constants.RuleType, payload string, policy constants.Policy) (*Domain, error) {
	normalized := NormalizeDomainPayload(ruleType, payload)
	rule := &Domain{RuleType: ruleType, Payload: normalized, Policy: policy}

	if !rule.Valid() {
		return nil, fmt.Errorf("invalid domain rule")
	}

	return rule, nil
}

func isContainsDomain(rType constants.RuleType, value string, s string) bool {
	switch rType {
	case constants.RuleDomainKeyword:
		return strings.Contains(strings.ToLower(s), strings.ToLower(value))
	case constants.RuleDomainRegex:
		pattern, err := regexp.Compile(value)
		if err != nil {
			return false
		}
		return pattern.MatchString(s)
	case constants.RuleDomainSuffix:
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		suffix := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(value), "."), "."))
		if suffix == "" || !strings.HasSuffix(host, suffix) {
			return false
		}
		return len(host) == len(suffix) || host[len(host)-len(suffix)-1] == '.'
	case constants.RuleDomain:
		host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
		target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), "."))
		return host != "" && host == target
	}
	return false
}

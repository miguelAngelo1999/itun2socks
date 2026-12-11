package rule_engine

import (
	"embed"
	"fmt"
	"io/fs"
	"slices"
	"strings"

	"github.com/igoogolx/itun2socks/internal/constants"
	"github.com/igoogolx/itun2socks/pkg/list"
	"github.com/igoogolx/itun2socks/pkg/log"
)

//go:embed rules/*
var data embed.FS

func trimArr(arr []string) (r []string) {
	for _, e := range arr {
		r = append(r, strings.TrimSpace(e))
	}
	return
}

func GetRuleIds() ([]string, error) {
	ruleFiles, err := data.ReadDir("rules")
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool, len(ruleFiles))
	for _, rule := range ruleFiles {
		present[rule.Name()] = true
	}
	preferredOrder := []string{"proxy_all", "custom_rules", "bypass_except_proxy", "bypass_all"}
	rules := make([]string, 0, len(ruleFiles))
	for _, name := range preferredOrder {
		if present[name] {
			rules = append(rules, name)
			delete(present, name)
		}
	}
	for _, rule := range ruleFiles {
		if present[rule.Name()] {
			rules = append(rules, rule.Name())
		}
	}
	return rules, nil
}

func Parse(name string, extraRules []string) ([]Rule, error) {
	parsed, err := ParseToParsedRules(name, extraRules)
	if err != nil {
		return nil, err
	}
	rules := make([]Rule, 0, len(parsed))
	for _, p := range parsed {
		rules = append(rules, p.Rule)
	}
	return rules, nil
}

// ParseToParsedRules builds the ordered rule list, user rules first so they take
// precedence over the built-in set.
func ParseToParsedRules(name string, extraRules []string) ([]ParsedRule, error) {
	return parseToParsedRules(name, extraRules, nil)
}

func parseToParsedRules(name string, extraRules []string, knownProxyIds []string) ([]ParsedRule, error) {
	var rules []ParsedRule

	// Map removed legacy Chinese/GFW ruleset names to custom_rules so older
	// configs keep working seamlessly without failing startup.
	if name == "bypass_cn" || name == "proxy_gfw" {
		name = "custom_rules"
	}

	builtInItems, err := readFile("rules/" + name)
	if err != nil {
		return nil, err
	}

	// Catch-all modes filter which custom rules survive, so the built-in
	// catch-all actually does what the mode name says. Three shapes:
	//
	//   bypass_all               — keep only REJECT custom rules (ad/malware
	//     blocking applies in every mode; a REJECT blocks, never routes through
	//     a proxy, so it doesn't violate "bypass all"). Everything else
	//     (DIRECT/PROXY/named-proxy) is dropped so routing is uniform.
	//
	//   proxy_all                — keep REJECT and DIRECT custom rules so users
	//     can bypass specific apps/domains (e.g. Mail -> DIRECT) while
	//     everything else goes through the selected proxy.
	//
	//   bypass_except_proxy      — "ignorar tudo" but honor per-proxy rules:
	//     keep REJECT **and** rules targeting a SPECIFIC named proxy (policy is
	//     a proxy id, i.e. not a built-in DIRECT/REJECT/PROXY). Drop generic
	//     DIRECT and PROXY-selected rules. Lets a few domains/processes go to
	//     their dedicated proxy while all other traffic is DIRECT.
	//
	// A rule's GetPolicy() is a built-in (DIRECT/REJECT/PROXY) or a proxy id.
	rejectOnly := name == "bypass_all"
	keepRejectAndDirect := name == "proxy_all"
	keepRejectAndNamedProxy := name == "bypass_except_proxy"

	for _, line := range extraRules {
		rule, protocol, err := parseRawValueWithProtocol(line, knownProxyIds)
		if err != nil {
			continue
		}
		pol := rule.GetPolicy()
		if rejectOnly && pol != constants.PolicyReject {
			continue
		}
		if keepRejectAndDirect && pol != constants.PolicyReject && pol != constants.PolicyDirect {
			continue
		}
		if keepRejectAndNamedProxy {
			// Keep REJECT and named-proxy rules; drop DIRECT and PROXY-selected.
			isNamedProxy := !constants.IsBuiltInPolicy(pol)
			if pol != constants.PolicyReject && !isNamedProxy {
				continue
			}
		}
		// These rules come from the user's Rules page. Flag them so routing can
		// let an explicit user rule override a proxy's PAC verdict.
		if m, ok := rule.(userRuleMarker); ok {
			m.markUserAuthored()
		}
		rules = append(rules, ParsedRule{Rule: rule, Protocol: protocol})
	}
	for _, line := range builtInItems {
		// Built-in sets never carry a protocol field or a named proxy.
		rule, err := ParseRawValue(line)
		if err == nil {
			rules = append(rules, ParsedRule{Rule: rule, Protocol: constants.RuleProtocolAny})
		}
	}
	return rules, nil
}

// ParseRawValue parses a three-field rule with a built-in policy.
func ParseRawValue(line string) (Rule, error) {
	rule, _, err := parseRawValueWithProtocol(line, nil)
	return rule, err
}

// ParseRawValueWithPolicies parses a rule that may name one of knownProxyIds as
// its policy, and may carry a fourth protocol field.
func ParseRawValueWithPolicies(line string, knownProxyIds []string) (Rule, constants.RuleProtocol, error) {
	return parseRawValueWithProtocol(line, knownProxyIds)
}

// parseRawValueWithProtocol accepts:
//
//	TYPE,VALUE,POLICY
//	TYPE,VALUE,POLICY,PROTOCOL
//
// POLICY is DIRECT, REJECT, PROXY, or the id of a proxy listed in
// knownProxyIds. PROTOCOL is tcp or udp.
func parseRawValueWithProtocol(line string, knownProxyIds []string) (Rule, constants.RuleProtocol, error) {
	chunks := trimArr(strings.Split(strings.TrimSpace(line), ","))
	if len(chunks) < 3 {
		return nil, constants.RuleProtocolAny, fmt.Errorf("invalid rule line: %q", line)
	}

	// URL payloads (e.g. URL-PREFIX / URL-KEYWORD / URL-REGEX) may contain commas.
	// Parse TYPE from the front and POLICY (+ optional PROTOCOL) from the back.
	ruleType := constants.RuleType(chunks[0])
	if constants.IsUrlRuleType(ruleType) && len(chunks) > 3 {
		last := chunks[len(chunks)-1]
		if proto := constants.ParseRuleProtocol(last); proto != constants.RuleProtocolAny {
			if len(chunks) < 4 {
				return nil, constants.RuleProtocolAny, fmt.Errorf("invalid rule line: %q", line)
			}
			val := strings.Join(chunks[1:len(chunks)-2], ",")
			pol := chunks[len(chunks)-2]
			rule, err := parseItem(chunks[0], val, pol, knownProxyIds)
			return rule, proto, err
		}
		val := strings.Join(chunks[1:len(chunks)-1], ",")
		pol := last
		rule, err := parseItem(chunks[0], val, pol, knownProxyIds)
		return rule, constants.RuleProtocolAny, err
	}

	// A DNS-MAP payload embeds its own separator, so the value chunk is not
	// necessarily free of punctuation, but the field count is still fixed.
	switch len(chunks) {
	case 3:
		rule, err := parseItem(chunks[0], chunks[1], chunks[2], knownProxyIds)
		return rule, constants.RuleProtocolAny, err
	case 4:
		protocol := constants.ParseRuleProtocol(chunks[3])
		if protocol == constants.RuleProtocolAny {
			return nil, constants.RuleProtocolAny,
				fmt.Errorf("unknown protocol %q in rule %q", chunks[3], line)
		}
		rule, err := parseItem(chunks[0], chunks[1], chunks[2], knownProxyIds)
		return rule, protocol, err
	default:
		return nil, constants.RuleProtocolAny, fmt.Errorf("invalid rule line: %q", line)
	}
}

func ParseItem(rawRuleType, value, rawPolicy string) (Rule, error) {
	return parseItem(rawRuleType, value, rawPolicy, nil)
}

// ParseItemWithPolicies is ParseItem allowing a named proxy as the policy.
func ParseItemWithPolicies(rawRuleType, value, rawPolicy string, knownProxyIds []string) (Rule, error) {
	return parseItem(rawRuleType, value, rawPolicy, knownProxyIds)
}

func parseItem(rawRuleType, value, rawPolicy string, knownProxyIds []string) (Rule, error) {
	ruleType := constants.RuleType(rawRuleType)
	policy := constants.Policy(rawPolicy)

	// A policy is valid when it is built in, or when it names a proxy the caller
	// declared. Rejecting an unknown name rather than defaulting is deliberate:
	// a rule whose target no longer exists must not quietly route somewhere
	// else, which is what silently happened when a referenced proxy was deleted.
	if !constants.IsBuiltInPolicy(policy) {
		if !slices.Contains(knownProxyIds, rawPolicy) {
			return nil, fmt.Errorf("unknown policy %q", rawPolicy)
		}
	}

	var rule Rule
	var err error

	switch ruleType {
	case constants.RuleIpCidr:
		rule, err = NewIpCidrRule(value, policy)
	case constants.RuleDomain,
		constants.RuleDomainKeyword,
		constants.RuleDomainSuffix,
		constants.RuleDomainRegex:
		rule, err = NewDomainRule(ruleType, value, policy)
	case constants.RuleProcess:
		rule, err = NewProcessRule(ruleType, value, policy)
	case constants.RuleDnsMap:
		rule, err = NewDnsMapRule(value, policy)
	case constants.RuleUrlPrefix,
		constants.RuleUrlKeyword,
		constants.RuleUrlRegex:
		rule, err = NewUrlRule(ruleType, value, policy)
	default:
		err = fmt.Errorf("rule type not match: %v", ruleType)
	}
	return rule, err
}

func readFile(path string) ([]string, error) {
	file, err := data.Open(path)
	if err != nil {
		return nil, err
	}
	defer func(file fs.File) {
		err := file.Close()
		if err != nil {
			log.Warnln(log.FormatLog(log.ConfigurationPrefix, "fail to close geo file: %v"), path)
		}
	}(file)
	items, err := list.ParseFile(file)
	if err != nil {
		return nil, err
	}
	return items, nil
}

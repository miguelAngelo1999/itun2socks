package rule_engine

import (
	"errors"
	"slices"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/igoogolx/itun2socks/internal/constants"
)

type Rule interface {
	Match(value string) bool
	Value() string
	GetPolicy() constants.Policy
	Type() constants.RuleType
	Valid() bool
	// IsUserRule reports whether this rule was authored by the user in the Rules
	// page (as opposed to a built-in catch-all or a built-in ruleset item).
	//
	// This distinction drives routing precedence: an explicit user rule always
	// wins over a proxy's PAC verdict, whereas a built-in rule yields to PAC.
	IsUserRule() bool
}

// userAuthored is embedded by every concrete rule type to carry (and expose)
// the "authored in the Rules page" flag without each type re-declaring it.
// A rule is user-authored only when markUserAuthored has been called on it,
// which parseToParsedRules does for rules coming from the user's extra rules
// list and never for built-in ruleset items.
type userAuthored struct {
	userRule bool
}

func (u *userAuthored) IsUserRule() bool  { return u != nil && u.userRule }
func (u *userAuthored) markUserAuthored() { u.userRule = true }

// userRuleMarker is implemented by every concrete rule so parseToParsedRules can
// flag a freshly parsed user rule regardless of its concrete type.
type userRuleMarker interface {
	markUserAuthored()
}

type Engine struct {
	rules []ParsedRule
	cache *lru.Cache[string, Rule]
}

var ErrNotFound = errors.New("not found")

// MatchWithProtocol evaluates rules in declaration order and returns the first
// match, applying each rule's protocol restriction before its own condition.
//
// Results are cached only for protocol-agnostic lookups. A protocol-scoped
// lookup must not populate or read that cache, or a TCP-only rule matched once
// would be served back for the same host over UDP.
func (e *Engine) MatchWithProtocol(value string, types []constants.RuleType, protocol constants.RuleProtocol) (Rule, error) {
	if protocol == constants.RuleProtocolAny {
		if cached, ok := e.cache.Get(value); ok {
			return cached, nil
		}
	}

	for _, parsed := range e.rules {
		if !parsed.appliesTo(protocol) {
			continue
		}
		if !slices.Contains(types, parsed.Rule.Type()) {
			continue
		}
		if parsed.Rule.Match(value) {
			if protocol == constants.RuleProtocolAny {
				e.cache.Add(value, parsed.Rule)
			}
			return parsed.Rule, nil
		}
	}
	return nil, ErrNotFound
}

// Match evaluates without protocol information, for callers that have none.
func (e *Engine) Match(value string, types []constants.RuleType) (Rule, error) {
	return e.MatchWithProtocol(value, types, constants.RuleProtocolAny)
}

// MatchURL evaluates URL-PREFIX, URL-KEYWORD, and URL-REGEX rules in user order.
// Never uses the domain/IP LRU cache because full URLs are high-cardinality.
func (e *Engine) MatchURL(fullURL string) (Rule, error) {
	if e == nil || fullURL == "" {
		return nil, ErrNotFound
	}
	for _, parsed := range e.rules {
		if !constants.IsUrlRuleType(parsed.Rule.Type()) {
			continue
		}
		if parsed.Rule.Match(fullURL) {
			return parsed.Rule, nil
		}
	}
	return nil, ErrNotFound
}

// ExtractMITMTargets analyzes all active URL rules in the engine and returns:
//   - targetedHosts: exact or "*.suffix" hosts referenced by URL rules (used by Targeted MITM)
//   - protectedRejectHosts: hosts covered by explicit URL-* -> REJECT rules (protected from TLS auto-splice)
//   - hasUnanchored: true if any URL rule has no anchored host (e.g. "URL-KEYWORD,/tracking")
func (e *Engine) ExtractMITMTargets() (targetedHosts []string, protectedRejectHosts []string, hasUnanchored bool) {
	if e == nil {
		return nil, nil, false
	}
	seenTarget := make(map[string]struct{})
	seenReject := make(map[string]struct{})
	for _, parsed := range e.rules {
		ur, ok := parsed.Rule.(*UrlRule)
		if !ok {
			continue
		}
		host, anchored := ur.TargetHost()
		if !anchored {
			hasUnanchored = true
			continue
		}
		if _, dup := seenTarget[host]; !dup {
			seenTarget[host] = struct{}{}
			targetedHosts = append(targetedHosts, host)
		}
		if ur.GetPolicy() == constants.PolicyReject {
			if _, dup := seenReject[host]; !dup {
				seenReject[host] = struct{}{}
				protectedRejectHosts = append(protectedRejectHosts, host)
			}
		}
	}
	return targetedHosts, protectedRejectHosts, hasUnanchored
}

func (e *Engine) AddCache(value string, rule Rule) {
	e.cache.Add(value, rule)
}

// Rules exposes the parsed rules in evaluation order, for diagnostics.
func (e *Engine) Rules() []ParsedRule {
	out := make([]ParsedRule, len(e.rules))
	copy(out, e.rules)
	return out
}

func New(name string, extraRules []string) (*Engine, error) {
	rules, err := ParseToParsedRules(name, extraRules)
	if err != nil {
		return nil, err
	}
	cache, err := lru.New[string, Rule](1024)
	if err != nil {
		return nil, err
	}
	return &Engine{rules, cache}, nil
}

// NewWithPolicies builds an engine that also accepts policies naming a specific
// proxy. knownProxyIds lists the ids a rule may legitimately target; a rule
// naming anything else is dropped, as before.
func NewWithPolicies(name string, extraRules []string, knownProxyIds []string) (*Engine, error) {
	rules, err := parseToParsedRules(name, extraRules, knownProxyIds)
	if err != nil {
		return nil, err
	}
	cache, err := lru.New[string, Rule](1024)
	if err != nil {
		return nil, err
	}
	return &Engine{rules, cache}, nil
}

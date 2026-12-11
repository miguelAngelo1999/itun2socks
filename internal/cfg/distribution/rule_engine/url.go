package rule_engine

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/igoogolx/itun2socks/internal/constants"
)

// UrlRule matches a full HTTP/HTTPS/WS/WSS URL after TLS decryption (or on
// plain HTTP requests) using URL-PREFIX, URL-KEYWORD, or URL-REGEX.
type UrlRule struct {
	userAuthored
	RuleType constants.RuleType `json:"ruleType"`
	Payload  string             `json:"payload"`
	Policy   constants.Policy   `json:"policy"`

	// Precomputed fields for fast hot-path matching and MITM host scoping.
	regex          *regexp.Regexp
	prefixScheme   string // "" means match any scheme (http/https/ws/wss)
	prefixHost     string // lowercase host (may start with "*.")
	prefixPath     string // starts with "/" (or "" for whole-host)
	prefixRawQuery string
	anchoredHost   string // non-empty when Targeted MITM knows the exact host(s)
}

func (u *UrlRule) GetPolicy() constants.Policy { return u.Policy }
func (u *UrlRule) Type() constants.RuleType    { return u.RuleType }
func (u *UrlRule) Value() string               { return u.Payload }
func (u *UrlRule) Valid() bool                 { return strings.TrimSpace(u.Payload) != "" }

// TargetHost returns the host pattern this URL rule applies to (e.g.
// "youtube.com" or "*.google.com") and true if the rule is host-anchored.
// Targeted MITM uses this to decrypt ONLY hosts that have active URL rules.
func (u *UrlRule) TargetHost() (string, bool) {
	if u == nil || u.anchoredHost == "" {
		return "", false
	}
	return u.anchoredHost, true
}

func NewUrlRule(ruleType constants.RuleType, payload string, policy constants.Policy) (*UrlRule, error) {
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return nil, fmt.Errorf("invalid URL rule: empty payload")
	}

	r := &UrlRule{
		RuleType: ruleType,
		Payload:  trimmed,
		Policy:   policy,
	}

	switch ruleType {
	case constants.RuleUrlPrefix:
		scheme, host, path, query, err := parseURLPrefixPattern(trimmed)
		if err != nil {
			return nil, err
		}
		r.prefixScheme = scheme
		r.prefixHost = host
		r.prefixPath = path
		r.prefixRawQuery = query
		r.anchoredHost = host

	case constants.RuleUrlKeyword:
		r.anchoredHost = extractAnchoredHostFromKeyword(trimmed)

	case constants.RuleUrlRegex:
		re, err := regexp.Compile(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid URL-REGEX %q: %w", trimmed, err)
		}
		r.regex = re
		r.anchoredHost = extractAnchoredHostFromRegex(trimmed)

	default:
		return nil, fmt.Errorf("unsupported URL rule type: %v", ruleType)
	}

	return r, nil
}

// Match evaluates fullURL (e.g. "https://youtube.com/shorts/abc?x=1").
func (u *UrlRule) Match(fullURL string) bool {
	if u == nil || fullURL == "" {
		return false
	}
	switch u.RuleType {
	case constants.RuleUrlPrefix:
		return u.matchPrefix(fullURL)
	case constants.RuleUrlKeyword:
		return strings.Contains(strings.ToLower(normalizeURLForMatch(fullURL)), strings.ToLower(u.Payload))
	case constants.RuleUrlRegex:
		if u.regex == nil {
			return false
		}
		return u.regex.MatchString(fullURL) || u.regex.MatchString(normalizeURLForMatch(fullURL))
	default:
		return false
	}
}

func (u *UrlRule) matchPrefix(fullURL string) bool {
	parsed, err := url.Parse(fullURL)
	if err != nil || parsed.Host == "" {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if u.prefixScheme != "" && scheme != u.prefixScheme {
		// Treat wss as matching https rules and ws as matching http rules when
		// the user wrote https:// or http://.
		if !(u.prefixScheme == "https" && scheme == "wss") &&
			!(u.prefixScheme == "http" && scheme == "ws") {
			return false
		}
	}

	host := stripDefaultPort(strings.ToLower(parsed.Host), scheme)
	if !matchURLHost(host, u.prefixHost) {
		return false
	}

	reqPath := parsed.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	if u.prefixPath != "" && u.prefixPath != "/" {
		if !strings.HasPrefix(strings.ToLower(reqPath), strings.ToLower(u.prefixPath)) {
			return false
		}
	}
	if u.prefixRawQuery != "" {
		if !strings.HasPrefix(strings.ToLower(parsed.RawQuery), strings.ToLower(u.prefixRawQuery)) {
			return false
		}
	}
	return true
}

func matchURLHost(host, pattern string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	p := strings.ToLower(strings.TrimSpace(pattern))
	if h == "" || p == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		base := p[2:]
		return h == base || strings.HasSuffix(h, "."+base)
	}
	return h == p
}

func stripDefaultPort(hostPort, scheme string) string {
	h, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return hostPort
	}
	if (port == "443" && (scheme == "https" || scheme == "wss")) ||
		(port == "80" && (scheme == "http" || scheme == "ws")) {
		return h
	}
	return hostPort
}

func normalizeURLForMatch(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return raw
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := stripDefaultPort(strings.ToLower(parsed.Host), scheme)
	path := parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	out := scheme + "://" + host + path
	if parsed.RawQuery != "" {
		out += "?" + parsed.RawQuery
	}
	return out
}

func parseURLPrefixPattern(raw string) (scheme, host, path, query string, err error) {
	s := strings.TrimSpace(raw)
	explicitScheme := ""
	if idx := strings.Index(s, "://"); idx > 0 {
		explicitScheme = strings.ToLower(s[:idx])
		s = s[idx+3:]
	}
	// Handle wildcard subdomain prefix "*.example.com/path" safely before url.Parse.
	wildcardPrefix := ""
	if strings.HasPrefix(s, "*.") {
		wildcardPrefix = "*."
		s = s[2:]
	}
	parsed, parseErr := url.Parse("https://" + s)
	if parseErr != nil || parsed.Host == "" {
		return "", "", "", "", fmt.Errorf("invalid URL-PREFIX %q: missing host", raw)
	}
	host = wildcardPrefix + stripDefaultPort(strings.ToLower(parsed.Host), explicitScheme)
	path = parsed.EscapedPath()
	if path == "" {
		path = "/"
	}
	return explicitScheme, host, path, parsed.RawQuery, nil
}

// extractAnchoredHostFromKeyword returns a host when a URL-KEYWORD payload is
// clearly host-anchored (e.g. "https://github.com/org/" or "youtube.com/shorts").
func extractAnchoredHostFromKeyword(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.Index(s, "://"); idx > 0 {
		s = s[idx+3:]
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "?") {
		return ""
	}
	slash := strings.IndexByte(s, '/')
	if slash <= 0 {
		return ""
	}
	cand := strings.ToLower(s[:slash])
	if h, _, err := net.SplitHostPort(cand); err == nil {
		cand = h
	}
	if looksLikeDomainHost(cand) {
		return cand
	}
	return ""
}

var anchoredRegexHostRe = regexp.MustCompile(`^\^?(?:https\??|wss\??|http|ws)://(?:\(\?:)?([a-zA-Z0-9-]+(?:\\?\.[a-zA-Z0-9-]+)+)(?:\))?(?::\d+)?(?:[/\\$?]|$)`)

func extractAnchoredHostFromRegex(raw string) string {
	m := anchoredRegexHostRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(m) < 2 {
		return ""
	}
	cand := strings.ToLower(strings.ReplaceAll(m[1], `\.`, `.`))
	if looksLikeDomainHost(cand) {
		return cand
	}
	return ""
}

func looksLikeDomainHost(s string) bool {
	if s == "" || !strings.Contains(s, ".") {
		return false
	}
	if strings.HasPrefix(s, "*.") {
		s = s[2:]
	}
	if strings.ContainsAny(s, " *?[](){}+|^$\\") {
		return false
	}
	parts := strings.Split(s, ".")
	if len(parts) < 2 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return true
}

// ExtractHostForURLRule parses a raw condition type + value and returns its
// anchored host (if any), used by configuration/rule_store.go to prevent OS
// direct-bypass exceptions from shadowing URL rules.
func ExtractHostForURLRule(ruleType constants.RuleType, value string) (string, bool) {
	r, err := NewUrlRule(ruleType, value, constants.PolicyProxy)
	if err != nil {
		return "", false
	}
	return r.TargetHost()
}

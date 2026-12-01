package rule_engine

import (
	"testing"

	"github.com/igoogolx/itun2socks/internal/constants"
)

func TestUrlPrefixRuleMatchingAndAnchors(t *testing.T) {
	r, err := NewUrlRule(constants.RuleUrlPrefix, "https://youtube.com/shorts/", constants.PolicyReject)
	if err != nil {
		t.Fatalf("NewUrlRule failed: %v", err)
	}
	if !r.Match("https://youtube.com/shorts/abc123") {
		t.Fatalf("expected match on shorts URL")
	}
	if !r.Match("https://youtube.com:443/shorts/abc123?t=10") {
		t.Fatalf("expected match with explicit default :443 port")
	}
	if !r.Match("wss://youtube.com/shorts/live") {
		t.Fatalf("expected wss to match https prefix rule")
	}
	if r.Match("https://youtube.com/watch?v=123") {
		t.Fatalf("unexpected match on /watch")
	}
	if r.Match("http://youtube.com/shorts/abc") {
		t.Fatalf("explicit https:// rule must not match plain http://")
	}

	host, anchored := r.TargetHost()
	if !anchored || host != "youtube.com" {
		t.Fatalf("expected anchored host youtube.com, got (%q, %v)", host, anchored)
	}

	// Wildcard host prefix without explicit scheme matches both http & https and subdomains.
	wr, err := NewUrlRule(constants.RuleUrlPrefix, "*.github.com/my-org/", constants.PolicyDirect)
	if err != nil {
		t.Fatalf("wildcard NewUrlRule failed: %v", err)
	}
	if !wr.Match("https://github.com/my-org/repo") || !wr.Match("https://api.github.com/my-org/repo") {
		t.Fatalf("expected wildcard URL-PREFIX to match apex and subdomain")
	}
	if wr.Match("https://api.github.com/other-org/repo") {
		t.Fatalf("unexpected match on other-org")
	}
	if h, ok := wr.TargetHost(); !ok || h != "*.github.com" {
		t.Fatalf("expected wildcard anchor *.github.com, got (%q, %v)", h, ok)
	}
}

func TestUrlKeywordAndRegexAndCommaSafety(t *testing.T) {
	rawRules := []string{
		"URL-PREFIX,https://youtube.com/shorts/,REJECT",
		"URL-REGEX,^https://api\\.example\\.com/v[1,2]/admin,DIRECT",
		"URL-KEYWORD,youtube.com/live,PROXY",
		"URL-KEYWORD,/tracking-pixel,REJECT",
	}
	eng, err := New("custom_rules", rawRules)
	if err != nil {
		t.Fatalf("New engine failed: %v", err)
	}

	// Verify comma inside URL-REGEX survived parser splitting!
	m, err := eng.MatchURL("https://api.example.com/v1/admin/users")
	if err != nil || m.GetPolicy() != constants.PolicyDirect || m.Type() != constants.RuleUrlRegex {
		t.Fatalf("expected URL-REGEX DIRECT match, got (%v, %v)", m, err)
	}

	m, err = eng.MatchURL("https://youtube.com/shorts/xyz")
	if err != nil || m.GetPolicy() != constants.PolicyReject {
		t.Fatalf("expected REJECT on shorts, got (%v, %v)", m, err)
	}

	m, err = eng.MatchURL("https://any-site.net/assets/tracking-pixel.gif")
	if err != nil || m.GetPolicy() != constants.PolicyReject {
		t.Fatalf("expected REJECT on unanchored keyword, got (%v, %v)", m, err)
	}

	if _, err := eng.MatchURL("https://youtube.com/watch?v=ok"); err != ErrNotFound {
		t.Fatalf("expected ErrNotFound for /watch, got %v", err)
	}

	targets, protected, hasUnanchored := eng.ExtractMITMTargets()
	if !hasUnanchored {
		t.Fatalf("expected hasUnanchored=true because of /tracking-pixel")
	}
	wantTargets := map[string]bool{"youtube.com": false, "api.example.com": false}
	for _, h := range targets {
		if _, ok := wantTargets[h]; ok {
			wantTargets[h] = true
		}
	}
	for h, seen := range wantTargets {
		if !seen {
			t.Fatalf("expected %s in targetedHosts, got %v", h, targets)
		}
	}
	if len(protected) != 1 || protected[0] != "youtube.com" {
		t.Fatalf("expected protectedRejectHosts=[youtube.com], got %v", protected)
	}
}

package configuration

// Rule storage keyed by opaque id.
//
// The previous representation was a flat []string in which the string served as
// both the rule definition and its identity, with disabled state encoded as a
// leading "#". Because the prefix altered the string, toggling a rule altered
// its identity, which broke every operation that matched by string equality:
// deleting a disabled rule could not find it, the same rule could exist twice in
// enabled and disabled form, and reordering rebuilt the array from whatever the
// client sent, silently dropping anything omitted.
//
// Here identity is an opaque id, state is a boolean, and match criteria are a
// list of conditions.

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/igoogolx/itun2socks/internal/cfg/distribution/rule_engine"
	"github.com/igoogolx/itun2socks/internal/constants"
)

var (
	ErrRuleNotFound  = errors.New("rule not found")
	ErrGroupNotFound = errors.New("rule group not found")
	ErrDuplicateRule = errors.New("a rule with the same conditions and policy already exists")
	ErrNoConditions  = errors.New("a rule needs at least one condition")
)

// DefaultGroupId is the sentinel for rules that belong to no explicit group.
// They are evaluated after every named group.
const DefaultGroupId = ""

// ── Reads ───────────────────────────────────────────────────────────────────

func GetRules() ([]RuleItem, error) {
	c, err := Read()
	if err != nil {
		return nil, err
	}
	return c.CustomizedRules, nil
}

func GetRuleGroups() ([]RuleGroup, error) {
	c, err := Read()
	if err != nil {
		return nil, err
	}
	return c.RuleGroups, nil
}

func GetRule(id string) (RuleItem, error) {
	rules, err := GetRules()
	if err != nil {
		return RuleItem{}, err
	}
	for _, r := range rules {
		if r.Id == id {
			return r, nil
		}
	}
	return RuleItem{}, ErrRuleNotFound
}

// EffectiveRules returns the rules to evaluate, in evaluation order.
//
// Groups are flattened in group order, then rules in rule order within each
// group, with the implicit default group last. Rules that are disabled, that
// belong to a disabled group, or that are broken are excluded.
//
// Disabling a group excludes its rules without touching each rule's own Enabled
// flag, so re-enabling the group restores exactly the previous state.
func EffectiveRules() ([]RuleItem, error) {
	c, err := Read()
	if err != nil {
		return nil, err
	}
	return EffectiveRulesFrom(c), nil
}

// EffectiveRulesFrom returns the rules to evaluate for a single Config snapshot,
// in evaluation order, excluding disabled rules, disabled groups, and broken rules.
func EffectiveRulesFrom(c Config) []RuleItem {
	return effectiveFrom(c)
}

// DirectBypassEntries returns OS-proxy "exception list" patterns derived from
// the user's enabled DIRECT rules (IP-CIDR, DOMAIN, DOMAIN-SUFFIX,
// DOMAIN-KEYWORD). These are handed to the system proxy so the browser/OS
// never routes that traffic to the proxy in the first place.
//
// This is why a Lux "DIRECT" rule alone was not enough for a LAN device
// (DVR/camera): in system/mixed mode the browser still CONNECTed to the proxy
// for that IP, and lux_core's own DIRECT dial could not reach the LAN host the
// same way a true browser-direct connection would. Pushing the rule into the
// OS exception list makes the browser bypass the proxy entirely for it —
// exactly like editing Windows Internet Options by hand.
//
// Entry forms produced (both WinINET ProxyOverride and macOS
// -setproxybypassdomains accept them):
//   - IP-CIDR 192.168.61.0/23      -> "192.168.61.*" (prefix wildcard)
//   - IP-CIDR single host a.b.c.d  -> "a.b.c.d"
//   - DOMAIN         example.com   -> "example.com"
//   - DOMAIN-SUFFIX  example.com   -> "*.example.com" and "example.com"
//   - DOMAIN-KEYWORD foo           -> "*foo*"
func DirectBypassEntries() ([]string, error) {
	c, err := Read()
	if err != nil {
		return nil, err
	}
	return DirectBypassEntriesFrom(c), nil
}

// DirectBypassEntriesFrom computes OS-proxy exception patterns from a single
// Config snapshot, honoring rule evaluation order and skipping protocol-scoped,
// compound, or shadowed DIRECT rules so earlier REJECT/PROXY rules cannot be
// bypassed by the OS proxy exception list.
func DirectBypassEntriesFrom(c Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}

	var blockingCidrs []netip.Prefix
	var blockingDomains []string
	var blockingSuffixes []string
	var blockingKeywords []string
	hasBlockingDomainRegex := false

	isShadowedCidr := func(val string) bool {
		pfx, ok := parseNormalizedPrefix(val)
		if !ok {
			return false
		}
		for _, b := range blockingCidrs {
			if b.Overlaps(pfx) {
				return true
			}
		}
		return false
	}

	isShadowedDomain := func(ruleType, val string) bool {
		if hasBlockingDomainRegex {
			return true
		}
		v := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(val), "."))
		if v == "" {
			return false
		}
		switch ruleType {
		case string(constants.RuleDomain):
			for _, d := range blockingDomains {
				if v == d {
					return true
				}
			}
			for _, s := range blockingSuffixes {
				if v == s || strings.HasSuffix(v, "."+s) {
					return true
				}
			}
			for _, k := range blockingKeywords {
				if strings.Contains(v, k) {
					return true
				}
			}
		case string(constants.RuleDomainSuffix):
			for _, d := range blockingDomains {
				if d == v || strings.HasSuffix(d, "."+v) {
					return true
				}
			}
			for _, s := range blockingSuffixes {
				if v == s || strings.HasSuffix(v, "."+s) || strings.HasSuffix(s, "."+v) {
					return true
				}
			}
			for _, k := range blockingKeywords {
				if strings.Contains(v, k) || strings.Contains(k, v) {
					return true
				}
			}
		case string(constants.RuleDomainKeyword):
			// Any earlier non-DIRECT domain/suffix/keyword could match a host
			// containing this keyword, so be fail-closed if any exist.
			if len(blockingDomains) > 0 || len(blockingSuffixes) > 0 || len(blockingKeywords) > 0 {
				return true
			}
		}
		return false
	}

	for _, r := range effectiveFrom(c) {
		// Any enabled URL-* rule (even DIRECT!) requires traffic for its target
		// host to pass through Lux so URL rules can evaluate per-path; never let
		// the OS system proxy exception list bypass Lux for those hosts.
		hasUrlCond := false
		for _, cond := range r.Conditions {
			rt := constants.RuleType(strings.ToUpper(strings.TrimSpace(cond.Type)))
			if constants.IsUrlRuleType(rt) {
				hasUrlCond = true
				if host, anchored := rule_engine.ExtractHostForURLRule(rt, cond.Value); anchored {
					if strings.HasPrefix(host, "*.") {
						blockingSuffixes = append(blockingSuffixes, strings.TrimPrefix(host, "*."))
					} else {
						blockingDomains = append(blockingDomains, host)
					}
				} else {
					hasBlockingDomainRegex = true
				}
			}
		}
		if hasUrlCond {
			continue
		}

		if r.Policy.Kind != PolicyKindDirect {
			for _, cond := range r.Conditions {
				val := strings.TrimSpace(cond.Value)
				if val == "" {
					continue
				}
				switch strings.ToUpper(strings.TrimSpace(cond.Type)) {
				case string(constants.RuleIpCidr):
					if pfx, ok := parseNormalizedPrefix(val); ok {
						blockingCidrs = append(blockingCidrs, pfx)
					}
				case string(constants.RuleDomain):
					blockingDomains = append(blockingDomains, strings.ToLower(val))
				case string(constants.RuleDomainSuffix):
					blockingSuffixes = append(blockingSuffixes, strings.ToLower(strings.TrimPrefix(val, ".")))
				case string(constants.RuleDomainKeyword):
					blockingKeywords = append(blockingKeywords, strings.ToLower(val))
				case string(constants.RuleDomainRegex):
					hasBlockingDomainRegex = true
				}
			}
			continue
		}

		// Skip protocol-scoped rules (tcp/udp) and compound multi-condition rules
		// so the OS HTTP proxy exception list does not over-broaden them.
		if strings.TrimSpace(r.Network) != "" || len(r.Conditions) != 1 {
			continue
		}

		cond := r.Conditions[0]
		val := strings.TrimSpace(cond.Value)
		if val == "" {
			continue
		}
		condType := strings.ToUpper(strings.TrimSpace(cond.Type))
		switch condType {
		case string(constants.RuleIpCidr):
			if isShadowedCidr(val) {
				continue
			}
			add(cidrToBypass(val))
		case string(constants.RuleDomain):
			if isShadowedDomain(condType, val) {
				continue
			}
			add(val)
		case string(constants.RuleDomainSuffix):
			if isShadowedDomain(condType, val) {
				continue
			}
			add("*." + strings.TrimPrefix(val, "."))
			add(strings.TrimPrefix(val, "."))
		case string(constants.RuleDomainKeyword):
			if isShadowedDomain(condType, val) {
				continue
			}
			add("*" + val + "*")
		}
	}
	return out
}

func parseNormalizedPrefix(raw string) (netip.Prefix, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return netip.Prefix{}, false
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return netip.PrefixFrom(addr, addr.BitLen()), true
	}
	pfx, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, false
	}
	return pfx.Masked(), true
}

// cidrToBypass converts an IP-CIDR to a proxy-bypass wildcard. For common /8,
// /16, /24 (and the frequent /23 the user hit) it emits an octet-prefix
// wildcard like "192.168.61.*"; otherwise it falls back to the bare IP, which
// still bypasses that exact host.
func cidrToBypass(cidr string) string {
	ip, mask, found := strings.Cut(cidr, "/")
	if !found {
		return ip // single host
	}
	octets := strings.Split(ip, ".")
	if len(octets) != 4 {
		return ip
	}
	switch strings.TrimSpace(mask) {
	case "8":
		return octets[0] + ".*"
	case "16":
		return octets[0] + "." + octets[1] + ".*"
	case "23", "24":
		return octets[0] + "." + octets[1] + "." + octets[2] + ".*"
	case "32":
		return ip
	default:
		// Non-octet mask: bypass the network base host at least.
		return octets[0] + "." + octets[1] + "." + octets[2] + ".*"
	}
}

func effectiveFrom(c Config) []RuleItem {
	groups := make([]RuleGroup, len(c.RuleGroups))
	copy(groups, c.RuleGroups)
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].Order < groups[j].Order })

	var out []RuleItem
	emit := func(groupId string) {
		var rs []RuleItem
		for _, r := range c.CustomizedRules {
			if r.GroupId != groupId {
				continue
			}
			if !r.Enabled || r.Broken != "" {
				continue
			}
			rs = append(rs, r)
		}
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Order < rs[j].Order })
		out = append(out, rs...)
	}

	for _, g := range groups {
		if !g.Enabled {
			continue
		}
		emit(g.Id)
	}
	emit(DefaultGroupId)
	return out
}

// ── Rendering ───────────────────────────────────────────────────────────────

// RawValue renders a rule in the engine's textual form.
//
// Disabled state is never encoded here: EffectiveRules has already excluded
// disabled rules, so a "#" prefix would be meaningless. That prefix is what
// made the old representation ambiguous.
func (r RuleItem) RawValue() string {
	if len(r.Conditions) == 0 {
		return ""
	}
	c := r.Conditions[0]
	parts := []string{c.Type, c.Value, string(r.PolicyValue())}
	if r.Network != "" {
		parts = append(parts, r.Network)
	}
	return strings.Join(parts, ",")
}

// PolicyValue maps a RulePolicy onto the engine's Policy type. A rule targeting
// a specific proxy yields that proxy's id.
func (r RuleItem) PolicyValue() constants.Policy {
	switch r.Policy.Kind {
	case PolicyKindDirect:
		return constants.PolicyDirect
	case PolicyKindReject:
		return constants.PolicyReject
	case PolicyKindProxy:
		return constants.Policy(r.Policy.ProxyId)
	default:
		return constants.PolicyProxy
	}
}

// PolicyLabel is the human-readable policy, resolving a proxy id to its current
// display name so a renamed proxy reads correctly everywhere.
func PolicyLabel(p RulePolicy, c Config) string {
	switch p.Kind {
	case PolicyKindDirect:
		return "DIRECT"
	case PolicyKindReject:
		return "REJECT"
	case PolicyKindProxy:
		if name := proxyNameById(c, p.ProxyId); name != "" {
			return name
		}
		// The proxy is gone. Report the id that was targeted rather than a
		// placeholder, so the label still says which proxy is missing.
		if p.ProxyId != "" {
			return p.ProxyId
		}
		return "unknown"
	default:
		return "PROXY"
	}
}

func proxyNameById(c Config, id string) string {
	for _, p := range c.Proxy {
		if fmt.Sprint(p["id"]) == id {
			return fmt.Sprint(p["name"])
		}
	}
	return ""
}

func proxyIdByName(c Config, name string) string {
	for _, p := range c.Proxy {
		if fmt.Sprint(p["name"]) == name {
			return fmt.Sprint(p["id"])
		}
	}
	return ""
}

// ── Slugs ───────────────────────────────────────────────────────────────────

var slugReplacer = strings.NewReplacer(
	".", "-", "/", "-", ":", "-", ";", "-", ",", "-",
	" ", "-", "_", "-", "*", "", "?", "", "\\", "-",
)

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = slugReplacer.Replace(s)
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	return strings.Trim(s, "-")
}

// makeSlug builds a readable label from every condition plus the policy, so a
// compound rule stays identifiable in logs.
func makeSlug(r RuleItem, c Config) string {
	parts := make([]string, 0, len(r.Conditions)*2+1)
	for _, cond := range r.Conditions {
		parts = append(parts, slugify(cond.Type), slugify(cond.Value))
	}
	parts = append(parts, slugify(PolicyLabel(r.Policy, c)))
	if r.Network != "" {
		parts = append(parts, slugify(r.Network))
	}
	return strings.Join(parts, "-")
}

// uniqueSlug appends a numeric disambiguator when needed. Requirement 3 makes
// exact content duplicates impossible, so this only triggers for values that
// normalise to the same slug.
func uniqueSlug(base string, taken map[string]bool) string {
	if !taken[base] {
		return base
	}
	for i := 2; ; i++ {
		candidate := base + "-" + strconv.Itoa(i)
		if !taken[candidate] {
			return candidate
		}
	}
}

func slugsInUse(c Config, exceptId string) map[string]bool {
	taken := make(map[string]bool, len(c.CustomizedRules))
	for _, r := range c.CustomizedRules {
		if r.Id == exceptId {
			continue
		}
		taken[r.Slug] = true
	}
	return taken
}

// ── Identity ────────────────────────────────────────────────────────────────

func nextRuleId(c *Config) string {
	if c.NextRuleId < 1 {
		c.NextRuleId = 1
	}
	id := "r" + strconv.Itoa(c.NextRuleId)
	c.NextRuleId++
	return id
}

func nextGroupId(c *Config) string {
	if c.NextGroupId < 1 {
		c.NextGroupId = 1
	}
	id := "g" + strconv.Itoa(c.NextGroupId)
	c.NextGroupId++
	return id
}

// ── Duplicate detection ─────────────────────────────────────────────────────

// conditionKey is the identity used for duplicate detection: the conditions,
// the policy and the protocol. Enabled state is deliberately excluded, so an
// enabled and a disabled copy of the same rule are duplicates. Under the old
// representation they were distinct strings and both survived.
func conditionKey(r RuleItem) string {
	cs := make([]string, 0, len(r.Conditions))
	for _, c := range r.Conditions {
		cs = append(cs, strings.ToLower(c.Type)+"="+c.Value)
	}
	sort.Strings(cs)
	return strings.Join(cs, "&") + "|" + r.Policy.Kind + ":" + r.Policy.ProxyId + "|" + r.Network
}

func findDuplicate(c Config, candidate RuleItem, exceptId string) (RuleItem, bool) {
	key := conditionKey(candidate)
	for _, r := range c.CustomizedRules {
		if r.Id == exceptId {
			continue
		}
		if conditionKey(r) == key {
			return r, true
		}
	}
	return RuleItem{}, false
}

// ── Validation ──────────────────────────────────────────────────────────────

func validate(c Config, r RuleItem) error {
	if len(r.Conditions) == 0 {
		return ErrNoConditions
	}
	for _, cond := range r.Conditions {
		ct := strings.ToUpper(strings.TrimSpace(cond.Type))
		cv := strings.TrimSpace(cond.Value)
		if ct == "" || cv == "" {
			return fmt.Errorf("condition needs a type and a value")
		}
		if ct == string(constants.RuleUrlRegex) || ct == string(constants.RuleDomainRegex) {
			if _, err := regexp.Compile(cv); err != nil {
				return fmt.Errorf("invalid regular expression %q: %w", cv, err)
			}
		}
		if ct == string(constants.RuleUrlPrefix) {
			if _, err := rule_engine.NewUrlRule(constants.RuleUrlPrefix, cv, constants.PolicyProxy); err != nil {
				return err
			}
		}
	}
	switch r.Policy.Kind {
	case PolicyKindDirect, PolicyKindReject, PolicyKindSelected:
	case PolicyKindProxy:
		if r.Policy.ProxyId == "" {
			return fmt.Errorf("policy targets a proxy but no proxy id was given")
		}
		if proxyNameById(c, r.Policy.ProxyId) == "" {
			return fmt.Errorf("policy targets proxy %q, which does not exist", r.Policy.ProxyId)
		}
	default:
		return fmt.Errorf("unknown policy kind %q", r.Policy.Kind)
	}
	return nil
}

// markBroken flags rules whose target proxy has disappeared.
//
// Such a rule is kept and reported rather than deleted, and is excluded from
// evaluation so it cannot quietly fall through to a different policy. Deleting a
// proxy previously left its rules in place with no indication they had stopped
// working.
func markBroken(c *Config) {
	for i := range c.CustomizedRules {
		r := &c.CustomizedRules[i]
		if r.Policy.Kind != PolicyKindProxy {
			r.Broken = ""
			continue
		}
		if proxyNameById(*c, r.Policy.ProxyId) == "" {
			r.Broken = fmt.Sprintf("proxy %q no longer exists", r.Policy.ProxyId)
		} else {
			r.Broken = ""
		}
	}
}

// ── Mutations ───────────────────────────────────────────────────────────────

func CreateRule(in RuleItem) (RuleItem, error) {
	c, err := Read()
	if err != nil {
		return RuleItem{}, err
	}
	if err := validate(c, in); err != nil {
		return RuleItem{}, err
	}
	if dup, found := findDuplicate(c, in, ""); found {
		return RuleItem{}, fmt.Errorf("%w: %s", ErrDuplicateRule, dup.Slug)
	}

	in.Id = nextRuleId(&c)
	in.Slug = uniqueSlug(makeSlug(in, c), slugsInUse(c, ""))
	in.Order = maxOrderInGroup(c, in.GroupId) + 1
	in.Broken = ""

	c.CustomizedRules = append(c.CustomizedRules, in)
	syncLegacyRules(&c)
	if err := Write(c); err != nil {
		return RuleItem{}, err
	}
	return in, nil
}

func UpdateRule(id string, in RuleItem) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfRule(c, id)
	if idx < 0 {
		return ErrRuleNotFound
	}
	if err := validate(c, in); err != nil {
		return err
	}
	if dup, found := findDuplicate(c, in, id); found {
		return fmt.Errorf("%w: %s", ErrDuplicateRule, dup.Slug)
	}

	existing := c.CustomizedRules[idx]

	// Identity, position and group membership are not editable through this
	// path; only the rule's content is. Preserving Id is the whole point.
	in.Id = existing.Id
	in.Order = existing.Order
	in.GroupId = existing.GroupId
	in.Slug = uniqueSlug(makeSlug(in, c), slugsInUse(c, id))

	c.CustomizedRules[idx] = in
	markBroken(&c)
	syncLegacyRules(&c)
	return Write(c)
}

// DeleteRule removes rules by id.
//
// No parsing and no string comparison, so a disabled rule deletes exactly like
// an enabled one. The old implementation validated the incoming string before
// matching, which rejected the "#" prefix and made deleting a disabled rule
// impossible.
func DeleteRule(ids []string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	kept := make([]RuleItem, 0, len(c.CustomizedRules))
	removed := 0
	for _, r := range c.CustomizedRules {
		if want[r.Id] {
			removed++
			continue
		}
		kept = append(kept, r)
	}
	if removed != len(want) {
		return ErrRuleNotFound
	}
	c.CustomizedRules = kept
	syncLegacyRules(&c)
	return Write(c)
}

// ToggleRule flips a rule's enabled flag. Identity is untouched.
func ToggleRule(id string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfRule(c, id)
	if idx < 0 {
		return ErrRuleNotFound
	}
	c.CustomizedRules[idx].Enabled = !c.CustomizedRules[idx].Enabled
	syncLegacyRules(&c)
	return Write(c)
}

// SetRuleEnabled sets the flag explicitly, for callers that know the state they
// want rather than wanting to invert it.
func SetRuleEnabled(id string, enabled bool) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfRule(c, id)
	if idx < 0 {
		return ErrRuleNotFound
	}
	c.CustomizedRules[idx].Enabled = enabled
	syncLegacyRules(&c)
	return Write(c)
}

// ReorderRules applies a new order to one group.
//
// Rules whose ids are absent from the request keep their prior relative order
// and follow the named ones; unknown ids are ignored. The old implementation
// replaced the whole array with the client's payload, so a filtered or stale
// client list silently deleted rules.
func ReorderRules(groupId string, ids []string) error {
	c, err := Read()
	if err != nil {
		return err
	}

	pos := make(map[string]int, len(ids))
	for i, id := range ids {
		pos[id] = i
	}

	var inGroup, others []RuleItem
	for _, r := range c.CustomizedRules {
		if r.GroupId == groupId {
			inGroup = append(inGroup, r)
		} else {
			others = append(others, r)
		}
	}

	sort.SliceStable(inGroup, func(i, j int) bool {
		pi, iok := pos[inGroup[i].Id]
		pj, jok := pos[inGroup[j].Id]
		switch {
		case iok && jok:
			return pi < pj
		case iok:
			return true
		case jok:
			return false
		default:
			// Neither was named: SliceStable preserves their existing order.
			return false
		}
	})

	for i := range inGroup {
		inGroup[i].Order = i
	}

	c.CustomizedRules = append(others, inGroup...)
	syncLegacyRules(&c)
	return Write(c)
}

func MoveRuleToGroup(ruleId, groupId string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfRule(c, ruleId)
	if idx < 0 {
		return ErrRuleNotFound
	}
	if groupId != DefaultGroupId && indexOfGroup(c, groupId) < 0 {
		return ErrGroupNotFound
	}
	c.CustomizedRules[idx].GroupId = groupId
	c.CustomizedRules[idx].Order = maxOrderInGroup(c, groupId) + 1
	syncLegacyRules(&c)
	return Write(c)
}

// ── Groups ──────────────────────────────────────────────────────────────────

func CreateGroup(name string) (RuleGroup, error) {
	c, err := Read()
	if err != nil {
		return RuleGroup{}, err
	}
	g := RuleGroup{
		Id:      nextGroupId(&c),
		Name:    strings.TrimSpace(name),
		Enabled: true,
		Order:   len(c.RuleGroups),
	}
	if g.Name == "" {
		return RuleGroup{}, fmt.Errorf("group needs a name")
	}
	c.RuleGroups = append(c.RuleGroups, g)
	return g, Write(c)
}

func RenameGroup(id, name string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfGroup(c, id)
	if idx < 0 {
		return ErrGroupNotFound
	}
	if strings.TrimSpace(name) == "" {
		return fmt.Errorf("group needs a name")
	}
	c.RuleGroups[idx].Name = strings.TrimSpace(name)
	return Write(c)
}

func ToggleGroup(id string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfGroup(c, id)
	if idx < 0 {
		return ErrGroupNotFound
	}
	c.RuleGroups[idx].Enabled = !c.RuleGroups[idx].Enabled
	syncLegacyRules(&c)
	return Write(c)
}

// DeleteGroup removes a group and moves its rules to the default group. Rules
// are never deleted as a side effect of deleting their container.
func DeleteGroup(id string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	idx := indexOfGroup(c, id)
	if idx < 0 {
		return ErrGroupNotFound
	}
	c.RuleGroups = append(c.RuleGroups[:idx], c.RuleGroups[idx+1:]...)
	for i := range c.CustomizedRules {
		if c.CustomizedRules[i].GroupId == id {
			c.CustomizedRules[i].GroupId = DefaultGroupId
		}
	}
	for i := range c.RuleGroups {
		c.RuleGroups[i].Order = i
	}
	syncLegacyRules(&c)
	return Write(c)
}

func ReorderGroups(ids []string) error {
	c, err := Read()
	if err != nil {
		return err
	}
	pos := make(map[string]int, len(ids))
	for i, id := range ids {
		pos[id] = i
	}
	sort.SliceStable(c.RuleGroups, func(i, j int) bool {
		pi, iok := pos[c.RuleGroups[i].Id]
		pj, jok := pos[c.RuleGroups[j].Id]
		switch {
		case iok && jok:
			return pi < pj
		case iok:
			return true
		case jok:
			return false
		default:
			return false
		}
	})
	for i := range c.RuleGroups {
		c.RuleGroups[i].Order = i
	}
	syncLegacyRules(&c)
	return Write(c)
}

// ── Proxy deletion impact ───────────────────────────────────────────────────

// RulesTargetingProxy reports which rules reference a proxy, so deleting it can
// say what will break instead of silently orphaning them.
func RulesTargetingProxy(proxyId string) ([]RuleItem, error) {
	rules, err := GetRules()
	if err != nil {
		return nil, err
	}
	var out []RuleItem
	for _, r := range rules {
		if r.Policy.Kind == PolicyKindProxy && r.Policy.ProxyId == proxyId {
			out = append(out, r)
		}
	}
	return out, nil
}

// ReassignRulesFromProxy repoints every rule targeting oldProxyId at a new
// policy, for use when a proxy is deleted.
func ReassignRulesFromProxy(oldProxyId string, newPolicy RulePolicy) error {
	c, err := Read()
	if err != nil {
		return err
	}
	changed := 0
	for i := range c.CustomizedRules {
		r := &c.CustomizedRules[i]
		if r.Policy.Kind == PolicyKindProxy && r.Policy.ProxyId == oldProxyId {
			r.Policy = newPolicy
			r.Slug = uniqueSlug(makeSlug(*r, c), slugsInUse(c, r.Id))
			changed++
		}
	}
	if changed == 0 {
		return nil
	}
	markBroken(&c)
	syncLegacyRules(&c)
	return Write(c)
}

// ── Legacy synchronisation ──────────────────────────────────────────────────

// syncLegacyRules regenerates Config.Rules from the store.
//
// This exists only so a downgrade to a build that predates the store still finds
// a usable list. Disabled rules are written with a "#" prefix purely for that
// compatibility window. Nothing in this codebase reads the field after
// migration.
func syncLegacyRules(c *Config) {
	out := make([]string, 0, len(c.CustomizedRules)+1)
	if c.SelectedRuleset != "" {
		out = append(out, c.SelectedRuleset)
	}

	groups := make([]RuleGroup, len(c.RuleGroups))
	copy(groups, c.RuleGroups)
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].Order < groups[j].Order })

	appendGroup := func(gid string) {
		var rs []RuleItem
		for _, r := range c.CustomizedRules {
			if r.GroupId == gid {
				rs = append(rs, r)
			}
		}
		sort.SliceStable(rs, func(i, j int) bool { return rs[i].Order < rs[j].Order })
		for _, r := range rs {
			raw := r.RawValue()
			if raw == "" {
				continue
			}
			if !r.Enabled {
				raw = "#" + raw
			}
			out = append(out, raw)
		}
	}
	for _, g := range groups {
		appendGroup(g.Id)
	}
	appendGroup(DefaultGroupId)

	c.Rules = out
}

// ── Helpers ─────────────────────────────────────────────────────────────────

func indexOfRule(c Config, id string) int {
	for i, r := range c.CustomizedRules {
		if r.Id == id {
			return i
		}
	}
	return -1
}

// dedupeRuleIds repairs a config that contains more than one rule sharing the
// same id. Historically (pre-id-store migrations, and a legacy add path) two
// rules could end up with the same id on disk; the symptom is a rule that
// appears twice in the UI, where editing only ever hits the first copy and the
// second cannot be addressed or deleted (its id resolves to the first, so a
// delete either removes the wrong row or 404s on the count check).
//
// This keeps the FIRST occurrence of each id untouched and assigns a fresh
// unique id (and slug) to every later duplicate, so both rules become
// independently editable and deletable. It also repairs an empty/blank id.
// Returns true if it changed anything (so the caller can persist the repair).
func dedupeRuleIds(c *Config) bool {
	seen := make(map[string]bool, len(c.CustomizedRules))
	changed := false
	for i := range c.CustomizedRules {
		id := c.CustomizedRules[i].Id
		if id == "" || seen[id] {
			newId := nextRuleId(c)
			c.CustomizedRules[i].Id = newId
			c.CustomizedRules[i].Slug = uniqueSlug(
				makeSlug(c.CustomizedRules[i], *c), slugsInUse(*c, newId))
			seen[newId] = true
			changed = true
			continue
		}
		seen[id] = true
	}
	return changed
}

func indexOfGroup(c Config, id string) int {
	for i, g := range c.RuleGroups {
		if g.Id == id {
			return i
		}
	}
	return -1
}

func sortGroupsByOrder(groups []RuleGroup) {
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].Order < groups[j].Order })
}

func sortRulesByOrder(rules []RuleItem) {
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Order < rules[j].Order })
}

func maxOrderInGroup(c Config, groupId string) int {
	max := -1
	for _, r := range c.CustomizedRules {
		if r.GroupId != groupId {
			continue
		}
		if r.Order > max {
			max = r.Order
		}
	}
	return max
}

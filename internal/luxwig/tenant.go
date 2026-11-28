package luxwig

import (
	"net/http"
	"sort"
	"strings"
)

// HeaderRule injects corporate tenant restriction headers and/or enforces
// SafeSearch on outbound HTTP/HTTPS requests matching HostSuffixes.
type HeaderRule struct {
	ID              string            `json:"id"`
	HostSuffixes    []string          `json:"hostSuffixes"`
	AddHeaders      map[string]string `json:"addHeaders"`
	ForceSafeSearch bool              `json:"forceSafeSearch"`
	Enabled         bool              `json:"enabled"`
}

// GoogleWorkspacePreset builds a HeaderRule enforcing Google Workspace allowed
// domains via the X-GoogApps-Allowed-Domains header.
func GoogleWorkspacePreset(allowedDomains ...string) HeaderRule {
	cleaned := make([]string, 0, len(allowedDomains))
	for _, d := range allowedDomains {
		if v := sanitizeHeaderValue(d); v != "" {
			cleaned = append(cleaned, v)
		}
	}
	headers := map[string]string{}
	if len(cleaned) > 0 {
		headers["X-GoogApps-Allowed-Domains"] = strings.Join(cleaned, ", ")
	}
	return HeaderRule{
		ID: "preset-google-workspace",
		HostSuffixes: []string{
			"google.com",
			"googleapis.com",
			"googleusercontent.com",
		},
		AddHeaders: headers,
		Enabled:    true,
	}
}

// Microsoft365Preset builds a HeaderRule enforcing Microsoft Entra ID / M365
// Tenant Restrictions v1 via Restrict-Access-To-Tenants and Restrict-Access-Context.
func Microsoft365Preset(allowedTenants []string, restrictContext string) HeaderRule {
	cleaned := make([]string, 0, len(allowedTenants))
	for _, t := range allowedTenants {
		if v := sanitizeHeaderValue(t); v != "" {
			cleaned = append(cleaned, v)
		}
	}
	headers := map[string]string{}
	if len(cleaned) > 0 {
		headers["Restrict-Access-To-Tenants"] = strings.Join(cleaned, ",")
	}
	if ctx := sanitizeHeaderValue(restrictContext); ctx != "" {
		headers["Restrict-Access-Context"] = ctx
	}
	return HeaderRule{
		ID: "preset-microsoft-365",
		HostSuffixes: []string{
			"login.microsoftonline.com",
			"login.microsoft.com",
			"login.windows.net",
		},
		AddHeaders: headers,
		Enabled:    true,
	}
}

// YouTubeRestrictPreset builds a HeaderRule enforcing YouTube Restricted Mode
// via the YouTube-Restrict header ("Strict" or "Moderate", defaults to "Strict").
func YouTubeRestrictPreset(mode string) HeaderRule {
	normalized := "Strict"
	if strings.EqualFold(strings.TrimSpace(mode), "moderate") {
		normalized = "Moderate"
	}
	return HeaderRule{
		ID: "preset-youtube-restrict",
		HostSuffixes: []string{
			"youtube.com",
			"youtubei.googleapis.com",
			"youtube.googleapis.com",
			"www.youtube-nocookie.com",
		},
		AddHeaders: map[string]string{
			"YouTube-Restrict": normalized,
		},
		Enabled: true,
	}
}

// SafeSearchPreset builds a HeaderRule enforcing SafeSearch across major search engines.
func SafeSearchPreset() HeaderRule {
	return HeaderRule{
		ID: "preset-safesearch",
		HostSuffixes: []string{
			"google.com",
			"bing.com",
			"duckduckgo.com",
			"youtube.com",
		},
		ForceSafeSearch: true,
		Enabled:         true,
	}
}

type appliedTenantAction struct {
	RuleID  string
	Headers []string
	Safe    bool
}

func applyTenantRules(rules []HeaderRule, req *http.Request) []appliedTenantAction {
	if req == nil || len(rules) == 0 {
		return nil
	}
	host := requestHost(req)
	if host == "" {
		return nil
	}

	var applied []appliedTenantAction
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		// Never spray tenant restriction headers globally when HostSuffixes is omitted.
		if !hostMatchesAnySuffix(host, rule.HostSuffixes, false) {
			continue
		}

		var injected []string
		if len(rule.AddHeaders) > 0 {
			keys := make([]string, 0, len(rule.AddHeaders))
			for k := range rule.AddHeaders {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				hk := strings.TrimSpace(k)
				hv := sanitizeHeaderValue(rule.AddHeaders[k])
				if hk == "" || hv == "" {
					continue
				}
				// Use Set so a client cannot spoof or override corporate tenant headers.
				req.Header.Set(hk, hv)
				injected = append(injected, hk)
			}
		}

		safeApplied := false
		if rule.ForceSafeSearch {
			safeApplied = applySafeSearch(req, host)
		}

		if len(injected) > 0 || safeApplied {
			applied = append(applied, appliedTenantAction{
				RuleID:  rule.ID,
				Headers: injected,
				Safe:    safeApplied,
			})
		}
	}
	return applied
}

func applySafeSearch(req *http.Request, host string) bool {
	if req == nil {
		return false
	}
	h := normalizeHost(host)
	// RFC 8674 Safe Preference header.
	req.Header.Set("Prefer", "safe")

	if req.URL == nil {
		return true
	}

	switch {
	case matchHostSuffix(h, "youtube.com"):
		if req.Header.Get("YouTube-Restrict") == "" {
			req.Header.Set("YouTube-Restrict", "Strict")
		}
	case matchHostSuffix(h, "google.com") || isGoogleSearchHost(h):
		if strings.HasPrefix(req.URL.Path, "/search") || req.URL.Query().Has("q") {
			q := req.URL.Query()
			q.Set("safe", "active")
			req.URL.RawQuery = q.Encode()
		}
	case matchHostSuffix(h, "bing.com"):
		if strings.HasPrefix(req.URL.Path, "/search") || req.URL.Query().Has("q") {
			q := req.URL.Query()
			q.Set("adlt", "strict")
			req.URL.RawQuery = q.Encode()
		}
	case matchHostSuffix(h, "duckduckgo.com"):
		if req.URL.Query().Has("q") || req.URL.Path == "/" || req.URL.Path == "" {
			q := req.URL.Query()
			q.Set("kp", "1")
			req.URL.RawQuery = q.Encode()
		}
	}
	return true
}

func isGoogleSearchHost(h string) bool {
	return strings.HasPrefix(h, "www.google.") || strings.HasPrefix(h, "google.")
}

func requestHost(req *http.Request) string {
	if req == nil {
		return ""
	}
	if req.URL != nil && strings.TrimSpace(req.URL.Host) != "" {
		return normalizeHost(req.URL.Host)
	}
	return normalizeHost(req.Host)
}

func sanitizeHeaderValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

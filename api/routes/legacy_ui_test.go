package routes

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/dop251/goja/parser"
	"github.com/go-chi/chi/v5"
)

func TestLegacyDashboardAuthAndCookieFlow(t *testing.T) {
	prevSecret := serverSecret
	serverSecret = "test-legacy-secret-123"
	defer func() { serverSecret = prevSecret }()

	r := chi.NewRouter()
	r.Get("/legacy", serveLegacyDashboard)
	r.Group(func(r chi.Router) {
		r.Use(authentication)
		r.Mount("/runtime-detail", runtimeDetailRouter())
		r.Mount("/net-switch", netSwitchRouter())
	})

	// 1. Unauthenticated access to /legacy is rejected.
	req := httptest.NewRequest(http.MethodGet, "/legacy", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token/cookie, got %d", rec.Code)
	}

	// 2. Wrong query token is rejected.
	req = httptest.NewRequest(http.MethodGet, "/legacy?token=wrong", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 with bad token, got %d", rec.Code)
	}

	// 3. Correct query token sets HttpOnly cookie and redirects to clean /legacy.
	req = httptest.NewRequest(http.MethodGet, "/legacy?token=test-legacy-secret-123", nil)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/legacy" {
		t.Fatalf("expected 302 -> /legacy, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || cookies[0].Name != "lux_token" || !cookies[0].HttpOnly {
		t.Fatalf("expected HttpOnly lux_token cookie, got %+v", cookies)
	}

	// 4. Subsequent GET /legacy with cookie serves HTML dashboard.
	req = httptest.NewRequest(http.MethodGet, "/legacy", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Lux — Legacy Control Panel") {
		t.Fatalf("expected 200 dashboard HTML, got %d", rec.Code)
	}

	// 5. Same cookie authenticates API endpoints like /runtime-detail/compat and /net-switch/status.
	req = httptest.NewRequest(http.MethodGet, "/runtime-detail/compat", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recommendedMode"`) {
		t.Fatalf("expected 200 compat JSON via cookie, got %d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/net-switch/status", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled"`) || !strings.Contains(rec.Body.String(), `"activeProxyName"`) {
		t.Fatalf("expected 200 net-switch status JSON via cookie, got %d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLegacyDashboardAutoSwitchAndI18nMarkers(t *testing.T) {
	prevSecret := serverSecret
	serverSecret = ""
	defer func() { serverSecret = prevSecret }()

	r := chi.NewRouter()
	r.Get("/legacy", serveLegacyDashboard)

	req := httptest.NewRequest(http.MethodGet, "/legacy", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from /legacy, got %d", rec.Code)
	}
	body := rec.Body.String()

	// Verify Auto-Switch UI elements & backend endpoints.
	autoSwitchMarkers := []string{
		`id="tab-autoswitch"`,
		`id="chkAutoSwitch"`,
		`id="chkStayConnected"`,
		`id="asStateBadge"`,
		`id="asActiveNet"`,
		`Probe / Switch Now`,
		`/net-switch/config`,
		`/net-switch/status`,
		`/net-switch/trigger`,
		`activeProxyName`,
		`preferredProxyName`,
		`stayConnected`,
	}
	for _, marker := range autoSwitchMarkers {
		if !strings.Contains(body, marker) {
			t.Errorf("legacy dashboard missing Auto-Switch marker %q", marker)
		}
	}

	// Verify Language Picker (EN, PT-BR, ES, IT, ZH) & localStorage persistence.
	i18nMarkers := []string{
		`id="langSelect"`,
		`<option value="en">EN</option>`,
		`<option value="pt-BR">PT-BR</option>`,
		`<option value="es">ES</option>`,
		`<option value="it">IT</option>`,
		`<option value="zh">ZH</option>`,
		`localStorage`,
		`lux_legacy_lang`,
		`'pt-BR':`,
		`'es':`,
		`'it':`,
		`'zh':`,
		`Troca Automática`,
		`Cambio Automático`,
		`Cambio Automatico`,
		`自动切换`,
	}
	for _, marker := range i18nMarkers {
		if !strings.Contains(body, marker) {
			t.Errorf("legacy dashboard missing i18n marker %q", marker)
		}
	}
}

func TestLegacyDashboardES5OnlyScript(t *testing.T) {
	html := string(legacyDashboardHTML)
	start := strings.Index(html, "<script>")
	end := strings.LastIndex(html, "</script>")
	if start < 0 || end <= start {
		t.Fatalf("could not locate <script>...</script> block in legacy_ui.html")
	}
	script := html[start+len("<script>") : end]

	// Ensure strict ES5 compatibility for legacy Windows 7 browsers (no arrow functions,
	// optional chaining, nullish coalescing, template literals, or let/const).
	forbiddenSubstrings := []struct {
		token  string
		reason string
	}{
		{"=>", "ES6 arrow function"},
		{"?.", "ES2020 optional chaining"},
		{"??", "ES2020 nullish coalescing"},
		{"`", "ES6 template literal"},
	}
	for _, f := range forbiddenSubstrings {
		if strings.Contains(script, f.token) {
			t.Errorf("legacy_ui.html <script> contains forbidden %s token %q", f.reason, f.token)
		}
	}

	reLetConst := regexp.MustCompile(`(?m)\b(let|const)\s+[A-Za-z_$]`)
	if match := reLetConst.FindString(script); match != "" {
		t.Errorf("legacy_ui.html <script> contains ES6 block-scoped declaration %q (use var for ES5)", match)
	}

	// Verify the entire <script> block parses cleanly with zero JS syntax errors.
	if _, err := parser.ParseFile(nil, "legacy_ui.js", script, 0); err != nil {
		t.Fatalf("legacy_ui.html <script> failed JS parse: %v", err)
	}
}

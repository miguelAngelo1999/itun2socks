package routes

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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

	// 5. Same cookie authenticates API endpoints like /runtime-detail/compat.
	req = httptest.NewRequest(http.MethodGet, "/runtime-detail/compat", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recommendedMode"`) {
		t.Fatalf("expected 200 compat JSON via cookie, got %d body=%s", rec.Code, rec.Body.String())
	}
}

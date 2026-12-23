package routes

import (
	_ "embed"
	"net/http"
	"strings"
)

//go:embed legacy_ui.html
var legacyDashboardHTML []byte

// serveLegacyDashboard serves a lightweight, self-contained HTML/CSS/JS
// management UI designed for Windows 7 / legacy browsers (Chrome 109,
// Firefox 115 ESR, Edge 109) and launched automatically by lux_win7.exe.
//
// Auth flow:
//   - If ?token=<secret> matches serverSecret, sets an HttpOnly SameSite=Strict
//     cookie (lux_token) and redirects to /legacy so the secret is removed from
//     the browser URL bar and history.
//   - Otherwise requires a valid lux_token cookie (when serverSecret != "").
func serveLegacyDashboard(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	if serverSecret != "" {
		if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
			if !safeEuqal(tok, serverSecret) {
				http.Error(w, "Unauthorized: invalid token", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{
				Name:     "lux_token",
				Value:    serverSecret,
				Path:     "/",
				HttpOnly: true,
				SameSite: http.SameSiteStrictMode,
			})
			http.Redirect(w, r, "/legacy", http.StatusFound)
			return
		}
		c, err := r.Cookie("lux_token")
		if err != nil || c == nil || !safeEuqal(c.Value, serverSecret) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`<!doctype html><html><head><meta charset="utf-8"><title>Lux</title></head><body style="font-family:Segoe UI,sans-serif;background:#111827;color:#f3f4f6;padding:40px"><h2>Lux Session Required</h2><p>Please open the dashboard from the Lux tray icon.</p></body></html>`))
			return
		}
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(legacyDashboardHTML)
}

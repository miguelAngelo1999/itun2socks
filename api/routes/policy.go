package routes

import (
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/policy"
)

func policyRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getPolicyStatus)
	return r
}

func getPolicyStatus(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, policy.CurrentStatus())
}

// rejectIfRestricted writes HTTP 403 Forbidden and returns true when the
// current session is locked down by machine-wide administrator policy.
func rejectIfRestricted(w http.ResponseWriter, r *http.Request) bool {
	if !policy.IsRestrictedSession() {
		return false
	}
	render.Status(r, http.StatusForbidden)
	render.JSON(w, r, render.M{"error": "restricted by administrator policy"})
	return true
}

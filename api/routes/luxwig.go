package routes

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/luxwig"
)

const luxwigPinHeader = "X-LuxWig-Pin"

// luxwigRouter exposes the undercover LuxWig SWG control API mounted at /luxwig.
func luxwigRouter() http.Handler {
	luxwig.DefaultEngine.EnsureInitialized()
	r := chi.NewRouter()
	r.Get("/status", getLuxWigStatus)
	r.Get("/config", getLuxWigConfig)
	r.Post("/config", updateLuxWigConfig)
	r.Post("/lock", lockLuxWig)
	r.Post("/unlock", unlockLuxWig)
	r.Post("/policy/sync", syncLuxWigPolicy)
	r.Get("/audit/recent", getLuxWigAuditRecent)
	r.Post("/audit/flush", flushLuxWigAudit)
	return r
}

func getLuxWigStatus(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, luxwig.DefaultEngine.Status())
}

func getLuxWigConfig(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, luxwig.DefaultEngine.GetConfig())
}

func updateLuxWigConfig(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var update luxwig.ConfigUpdate
	if err := render.DecodeJSON(r.Body, &update); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	pin := strings.TrimSpace(r.Header.Get(luxwigPinHeader))
	status, err := luxwig.DefaultEngine.UpdateConfig(update, pin)
	if err != nil {
		switch {
		case errors.Is(err, luxwig.ErrLocked):
			render.Status(r, http.StatusForbidden)
			render.JSON(w, r, NewError(err.Error()))
		case errors.Is(err, luxwig.ErrInvalidConfig):
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, NewError(err.Error()))
		default:
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, NewError(err.Error()))
		}
		return
	}
	render.JSON(w, r, status)
}

func lockLuxWig(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req struct {
		Pin string `json:"pin"`
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil && !errors.Is(err, io.EOF) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	if strings.TrimSpace(req.Pin) != "" {
		currentPin := strings.TrimSpace(r.Header.Get(luxwigPinHeader))
		if err := luxwig.DefaultEngine.SetLockPINWithAuth(req.Pin, currentPin); err != nil {
			if errors.Is(err, luxwig.ErrLocked) {
				render.Status(r, http.StatusForbidden)
				render.JSON(w, r, NewError(err.Error()))
				return
			}
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, NewError(err.Error()))
			return
		}
	}

	if err := luxwig.DefaultEngine.Lock(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	render.JSON(w, r, luxwig.DefaultEngine.Status())
}

func unlockLuxWig(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req struct {
		Pin string `json:"pin"`
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil && !errors.Is(err, io.EOF) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}
	pin := strings.TrimSpace(req.Pin)
	if pin == "" {
		pin = strings.TrimSpace(r.Header.Get(luxwigPinHeader))
	}

	if !luxwig.DefaultEngine.Unlock(pin) {
		render.Status(r, http.StatusForbidden)
		render.JSON(w, r, NewError("invalid PIN"))
		return
	}
	render.JSON(w, r, luxwig.DefaultEngine.Status())
}

func syncLuxWigPolicy(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	res, err := luxwig.DefaultEngine.SyncNow(r.Context())
	if err != nil {
		switch {
		case errors.Is(err, luxwig.ErrPolicySyncNotConfigured):
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, NewError(err.Error()))
		case errors.Is(err, luxwig.ErrInvalidSignature):
			render.Status(r, http.StatusForbidden)
			render.JSON(w, r, NewError(err.Error()))
		default:
			render.Status(r, http.StatusBadGateway)
			render.JSON(w, r, NewError(err.Error()))
		}
		return
	}
	render.JSON(w, r, render.M{
		"result": res,
		"status": luxwig.DefaultEngine.Status(),
	})
}

func getLuxWigAuditRecent(w http.ResponseWriter, r *http.Request) {
	limit := 0
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	events := luxwig.DefaultEngine.RecentAudit(limit)
	if events == nil {
		events = []luxwig.AuditEvent{}
	}
	status := luxwig.DefaultEngine.Status()
	render.JSON(w, r, render.M{
		"events":        events,
		"auditBuffered": status.AuditBuffered,
		"auditSent":     status.AuditSent,
	})
}

func flushLuxWigAudit(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	sent, err := luxwig.DefaultEngine.FlushAudit(r.Context())
	if err != nil {
		render.Status(r, http.StatusBadGateway)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	status := luxwig.DefaultEngine.Status()
	render.JSON(w, r, render.M{
		"flushed":       sent,
		"auditBuffered": status.AuditBuffered,
		"auditSent":     status.AuditSent,
	})
}

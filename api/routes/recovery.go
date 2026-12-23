package routes

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/dns"
	"github.com/igoogolx/itun2socks/internal/manager"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

var (
	flushOSDNSCacheFn  = flushOSDNSCachePlatform
	flushCoreDNSCacheFn = dns.FlushCaches
	forceResetProxyFn  = sysproxy.ForceReset
	isCoreStartedFn    = manager.GetIsStarted
	stopCoreFn         = func() error { return switchCtrl.ManualStop() }
)

func recoveryRouter() http.Handler {
	r := chi.NewRouter()
	r.Post("/flush-dns", flushDNS)
	r.Post("/reset-proxy", resetProxy)
	return r
}

func flushDNS(w http.ResponseWriter, r *http.Request) {
	flushCoreDNSCacheFn()
	steps := []sysproxy.RecoveryStep{
		{
			Name:   "Lux DNS cache",
			OK:     true,
			Detail: "Cleared internal DNS cache",
		},
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	osSteps := flushOSDNSCacheFn(ctx)
	steps = append(steps, osSteps...)

	allOK := true
	anyOSSucceeded := len(osSteps) == 0
	var failedDetails []string
	for _, st := range osSteps {
		if st.OK {
			anyOSSucceeded = true
		} else {
			allOK = false
			if st.Detail != "" {
				failedDetails = append(failedDetails, st.Name+": "+st.Detail)
			} else {
				failedDetails = append(failedDetails, st.Name)
			}
		}
	}

	ok := anyOSSucceeded
	summary := "DNS cache flushed"
	if !ok {
		summary = "Cleared Lux DNS cache; OS DNS flush failed: " + strings.Join(failedDetails, "; ")
	} else if !allOK && len(failedDetails) > 0 {
		summary = "DNS cache partially flushed (" + strings.Join(failedDetails, "; ") + ")"
	}

	log.Infoln("[recovery] flush-dns ok=%v summary=%s", ok, summary)
	render.JSON(w, r, render.M{
		"ok":      ok,
		"summary": summary,
		"steps":   steps,
	})
}

func resetProxy(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var steps []sysproxy.RecoveryStep
	stoppedCore := false
	ok := true

	if isCoreStartedFn() {
		if err := stopCoreFn(); err != nil {
			ok = false
			steps = append(steps, sysproxy.RecoveryStep{
				Name:   "Stop active proxy",
				OK:     false,
				Detail: err.Error(),
			})
		} else {
			stoppedCore = true
			steps = append(steps, sysproxy.RecoveryStep{
				Name:   "Stop active proxy",
				OK:     true,
				Detail: "Disconnected active proxy session",
			})
		}
	}

	resetSteps := forceResetProxyFn()
	steps = append(steps, resetSteps...)

	var failed []string
	for _, st := range steps {
		if !st.OK {
			ok = false
			if st.Detail != "" {
				failed = append(failed, st.Name+": "+st.Detail)
			} else {
				failed = append(failed, st.Name)
			}
		}
	}

	summary := "System proxy and DNS restored"
	if !ok {
		summary = "Proxy reset completed with warnings: " + strings.Join(failed, "; ")
	}

	log.Infoln("[recovery] reset-proxy ok=%v stoppedCore=%v summary=%s", ok, stoppedCore, summary)
	render.JSON(w, r, render.M{
		"ok":          ok,
		"stoppedCore": stoppedCore,
		"summary":     summary,
		"steps":       steps,
	})
}

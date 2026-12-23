package routes

import (
	"crypto/subtle"
	"net/http"
	"os"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/manager"
	"github.com/igoogolx/itun2socks/internal/oscompat"
	"github.com/igoogolx/itun2socks/internal/policy"
	"github.com/igoogolx/itun2socks/pkg/log"
)

func managerRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getStatus)
	r.Get("/status", getStatus)
	r.Post("/start", start)
	r.Post("/stop", stop)
	r.Post("/exit", exit)
	return r
}

func start(w http.ResponseWriter, r *http.Request) {
	rawConfig, err := configuration.Read()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	compat := oscompat.Current()
	if rawConfig.Setting.Mode != "system" && !IsElevated {
		if compat.IsLegacy && compat.GOOS == "windows" {
			// Legacy Windows (Win7/8) non-elevated start: allow executor.New()
			// to automatically adapt to System Proxy mode instead of blocking on UAC.
			log.Warnln(log.FormatLog(log.HubPrefix, "non-elevated start on %s with mode=%s — allowing automatic fallback to system proxy mode"), compat.OSName, rawConfig.Setting.Mode)
		} else {
			render.Status(r, http.StatusForbidden)
			render.JSON(w, r, NewErrorWithCode("administrator privileges are required to start in non-system proxy mode", NotElevatedErrorCode))
			return
		}
	}

	// Atomically cancel any pending captive-portal auto-resume and start manager.
	err = switchCtrl.ManualStart()
	if err != nil {
		log.Errorln(log.FormatLog(log.HubPrefix, "fail to start the client, err:%v"), err)
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

func stop(w http.ResponseWriter, r *http.Request) {
	// Atomically cancel any active captive-portal auto-resume loop and close
	// manager under switchCtrl.transitionMu so manual STOP is always respected.
	err := switchCtrl.ManualStop()
	if err != nil {
		log.Errorln(log.FormatLog(log.HubPrefix, "fail to stop the client, err:%v"), err)
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	render.NoContent(w, r)
}

type Status struct {
	IsStarted       bool `json:"isStarted"`
	IsTransitioning bool `json:"isTransitioning"`
}

func getStatus(w http.ResponseWriter, r *http.Request) {
	isStarted := manager.GetIsStarted()
	status := &Status{
		IsStarted:       isStarted,
		IsTransitioning: manager.IsTransitioning(),
	}
	render.JSON(w, r, status)
}

// AutoStartOnBoot starts the tunnel in-process immediately on lux_core startup
// when -auto_start is passed and setting.autoConnect is enabled, eliminating
// Dart<->Go round-trips and 2s startup delays on login/boot.
func AutoStartOnBoot() {
	rawConfig, err := configuration.Read()
	if err != nil {
		log.Warnln("[auto-start] failed to read config: %v", err)
		return
	}
	if !rawConfig.Setting.AutoConnect {
		return
	}
	// On shared computers, suppress auto-start so traffic never leaks under the
	// previous user's saved password. The UI must prompt for credentials first.
	if configuration.ShouldSuppressAutoStartForCredsPrompt(rawConfig.Setting.PromptCredsOnLogin) {
		log.Infoln("[boot] skipping auto-start: promptCredsOnLogin=%s — waiting for UI sign-in", rawConfig.Setting.PromptCredsOnLogin)
		return
	}
	compat := oscompat.Current()
	if rawConfig.Setting.Mode != "system" && !IsElevated && !(compat.IsLegacy && compat.GOOS == "windows") {
		log.Infoln("[auto-start] skipping in-process auto-start: mode=%s requires elevation", rawConfig.Setting.Mode)
		return
	}

	const maxAttempts = 6
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if manager.GetIsStarted() {
			return
		}
		switchCtrl.mu.Lock()
		epochBefore := switchCtrl.epoch
		switchCtrl.mu.Unlock()

		if err := switchCtrl.ManualStart(); err == nil {
			log.Infoln("[auto-start] tunnel started on boot (attempt %d/%d)", attempt, maxAttempts)
			return
		} else {
			log.Warnln("[auto-start] attempt %d/%d failed: %v", attempt, maxAttempts, err)
		}

		if attempt < maxAttempts {
			time.Sleep(500 * time.Millisecond)
			// Abort retries if a manual stop/start intervened while waiting.
			switchCtrl.mu.Lock()
			changed := switchCtrl.epoch != epochBefore+1
			switchCtrl.mu.Unlock()
			if changed {
				log.Infoln("[auto-start] aborted retries after external start/stop transition")
				return
			}
		}
	}
}

const (
	serviceControlSecretEnv = "LUX_SERVICE_CONTROL_SECRET"
	serviceControlHeader    = "X-Lux-Service-Control"
)

var (
	closeManagerOnExitFn = manager.Close
	exitProcessFn        = os.Exit
)

func isServiceControlAuthorized(r *http.Request) bool {
	expected := os.Getenv(serviceControlSecretEnv)
	if expected == "" {
		return false
	}
	given := r.Header.Get(serviceControlHeader)
	if given == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(given), []byte(expected)) == 1
}

func clearCredentialsBeforeExit() {
	st := policy.CurrentStatus()
	var userPromptMode string
	if cfg, err := configuration.Read(); err == nil {
		userPromptMode = cfg.Setting.PromptCredsOnLogin
	}
	clearByPolicy := policy.ShouldClearCredsOnLogoffForAccount(st.Policy, st.Managed, st.IsAdmin)
	effectivePrompt := policy.EffectivePromptCredsOnLoginForAccount(userPromptMode, st.IsAdmin)
	if clearByPolicy || effectivePrompt == "always" {
		clearUser := effectivePrompt != "" && effectivePrompt != "off"
		if n, err := configuration.ClearHttpSocksCredentials(clearUser); err != nil {
			log.Warnln("[exit] failed to clear http/socks5 credentials: %v", err)
		} else if n > 0 {
			log.Infoln("[exit] cleared http/socks5 credentials on %d proxies (clearUsername=%v)", n, clearUser)
		}
	}
}

func exit(w http.ResponseWriter, r *http.Request) {
	if st := policy.CurrentStatus(); st.IsRestricted && st.Policy.LockQuit && !isServiceControlAuthorized(r) {
		render.Status(r, http.StatusForbidden)
		render.JSON(w, r, render.M{"error": "restricted by administrator policy"})
		return
	}
	clearCredentialsBeforeExit()
	err := closeManagerOnExitFn()
	if err != nil {
		log.Warnln(log.FormatLog(log.HubPrefix, "fail to close the manger on exit, err:%v"), err)
	}
	exitProcessFn(0)
}

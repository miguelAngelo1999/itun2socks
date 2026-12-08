package manager

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/igoogolx/itun2socks/internal/blackbox"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/executor"
	"github.com/igoogolx/itun2socks/internal/pac"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

var (
	client        executor.Client
	mux           sync.Mutex
	transitioning atomic.Bool
)

func Start() error {
	mux.Lock()
	transitioning.Store(true)
	defer func() {
		transitioning.Store(false)
		mux.Unlock()
	}()
	var err, startErr, closeErr error
	defer func() {
		if err != nil || startErr != nil || closeErr != nil {
			client = nil
		}
	}()
	if GetIsStarted() {
		log.Infoln("%s", log.FormatLog(log.ExecutorPrefix, "client is already started"))
		if !sysproxy.EnsureCAEnvVars() {
			go sysproxy.ExportCACertsAndSetEnv()
		}
		return nil
	}
	client, err = executor.New()
	if err != nil {
		blackbox.Record("manager-start-failed", "executor.New: "+err.Error(), nil)
		return err
	}
	startErr = client.Start()
	if startErr != nil {
		log.Errorln(log.FormatLog(log.ExecutorPrefix, "fail to start the client: %v"), startErr)
		blackbox.Record("manager-start-failed", "client.Start: "+startErr.Error(), nil)
		closeErr = client.Close()
		if closeErr != nil {
			log.Errorln(log.FormatLog(log.ExecutorPrefix, "fail to close the client: %v"), closeErr)
		}
		return startErr
	}
	log.Infoln("%s", log.FormatLog(log.ExecutorPrefix, "started the client successfully"))
	blackbox.ManagerStarted()
	// A (re)start means fresh credentials/config — clear any auth-rejected
	// latch so the data path attempts the upstream again.
	blackbox.ClearAuthLatch()
	// Export ALL macOS/Windows system-trusted CAs into the Node.js PEM bundle
	// and point NODE_EXTRA_CA_CERTS at it for TUN mode. System and Mixed modes
	// already ran sysproxy.Set() inside client.Start(), so avoid repeating the
	// full 240+ cert keychain scan and Verify() loop twice on startup.
	if _, isTun := client.(*executor.TunClient); isTun {
		if sysproxy.EnsureCAEnvVars() {
			go sysproxy.ExportCACertsAndSetEnv()
		} else {
			sysproxy.ExportCACertsAndSetEnv()
		}
	}
	// Start a health check loop that probes the active proxy (or PAC upstream)
	// every 30 seconds instead of blindly dialing 8.8.8.8:53 on corporate LANs.
	blackbox.StartHealthCheckDynamic(30*time.Second, resolveActiveHealthProxy)
	return nil
}

func resolveActiveHealthProxy() (string, bool) {
	p, err := configuration.GetSelectedProxy()
	if err != nil || p == nil {
		return "", false
	}
	proxyType, _ := p["type"].(string)
	if proxyType == "direct" {
		return "", false
	}
	server := strings.TrimSpace(strVal(p["server"]))
	if server != "" {
		port := intVal(p["port"])
		if port > 0 {
			return net.JoinHostPort(server, strconv.Itoa(port)), proxyType == "socks5"
		}
	}
	// PAC-only proxy: evaluate its PAC for a representative external site.
	id := strings.TrimSpace(strVal(p["id"]))
	if id != "" {
		if directive, hasPAC, timedOut := pac.DefaultRegistry.EvalDirective(id, "https://www.google.com/", "www.google.com"); hasPAC && !timedOut {
			for _, d := range pac.ParseDirectives(directive) {
				if d.IsDirect() {
					return "", false
				}
				if d.Host != "" && d.Port != "" {
					return net.JoinHostPort(d.Host, d.Port), d.Scheme == "socks5"
				}
			}
		}
	}
	return "", false
}

func strVal(v any) string {
	s, _ := v.(string)
	return s
}

func intVal(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func Close() error {
	mux.Lock()
	transitioning.Store(true)
	defer func() {
		transitioning.Store(false)
		mux.Unlock()
	}()
	blackbox.StopHealthCheck()
	if client != nil {
		err := client.Close()
		client = nil
		if err != nil {
			blackbox.ManagerStopped("error: " + err.Error())
			return err
		}
	}
	log.Infoln("%s", log.FormatLog(log.ExecutorPrefix, "stopped the client successfully"))
	blackbox.ManagerStopped("clean shutdown")
	return nil
}

func GetIsStarted() bool {
	return client != nil
}

func IsTransitioning() bool {
	return transitioning.Load()
}

func RuntimeDetail(hubAddress string) (any, error) {
	return client.RuntimeDetail(hubAddress)
}

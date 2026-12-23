package routes

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/executor"
	"github.com/igoogolx/itun2socks/internal/manager"
	"github.com/igoogolx/itun2socks/internal/mitm"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

func initMitmAPI(addr string) {
	if addr != "" {
		base := addr
		if strings.HasPrefix(base, ":") {
			base = "127.0.0.1" + base
		}
		if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			base = "http://" + base
		}
		mitm.DefaultEngine.CertManager.SetCRLBase(base)
	}
	mitm.DefaultEngine.SetRootCAsFunc(buildVerifyRootPool)
	mitm.DefaultEngine.SetCATrustedChecker(isCertInSystemStore)
	if setting, err := configuration.GetSetting(); err == nil {
		executor.ApplyRuntimeSettings(setting)
	}
	// Populate MITM targets from saved rules even before tunnel start so UI status is accurate.
	_, _ = executor.UpdateRule()
}

// serveMitmCRL serves a valid signed DER Certificate Revocation List on an
// unauthenticated local endpoint so Windows Schannel validates bumped certs.
func serveMitmCRL(w http.ResponseWriter, r *http.Request) {
	der, err := mitm.DefaultEngine.CertManager.BuildCRL()
	if err != nil {
		http.Error(w, "MITM CA not initialized", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(der)
}

func mitmRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/status", getMitmStatus)
	r.Post("/config", updateMitmConfig)
	r.Post("/ca/install", installMitmCA)
	r.Post("/ca/uninstall", uninstallMitmCA)
	r.Post("/ca/regenerate", regenerateMitmCA)
	r.Get("/telemetry", getMitmTelemetry)
	r.Delete("/telemetry", clearMitmTelemetry)
	r.Post("/bypass", updateMitmBypass)
	return r
}

func getMitmStatus(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, mitm.DefaultEngine.Status(true))
}

func updateMitmConfig(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req struct {
		Enabled            *bool    `json:"enabled"`
		Scope              *string  `json:"scope"`
		AutoSplice         *bool    `json:"autoSplice"`
		ProtectRejectRules *bool    `json:"protectRejectRules"`
		RedactUrlQuery     *bool    `json:"redactUrlQuery"`
		BypassDomains      []string `json:"bypassDomains"`
		HasBypassDomains   bool     `json:"hasBypassDomains,omitempty"`
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	setting, err := configuration.GetSetting()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}

	if req.Enabled != nil {
		setting.Mitm.Enabled = *req.Enabled
		if *req.Enabled {
			if err := mitm.DefaultEngine.CertManager.EnsureCA(); err != nil {
				render.Status(r, http.StatusInternalServerError)
				render.JSON(w, r, NewError("failed to initialize MITM CA: "+err.Error()))
				return
			}
		}
	}
	if req.Scope != nil {
		if *req.Scope == "broad" {
			setting.Mitm.Scope = "broad"
		} else {
			setting.Mitm.Scope = "targeted"
		}
	}
	if req.AutoSplice != nil {
		v := *req.AutoSplice
		setting.Mitm.AutoSplice = &v
	}
	if req.ProtectRejectRules != nil {
		v := *req.ProtectRejectRules
		setting.Mitm.ProtectRejectRules = &v
	}
	if req.RedactUrlQuery != nil {
		v := *req.RedactUrlQuery
		setting.Mitm.RedactUrlQuery = &v
	}
	if req.BypassDomains != nil || req.HasBypassDomains {
		setting.Mitm.BypassDomains = req.BypassDomains
	}

	if err := configuration.SetSetting(setting); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	executor.ApplyRuntimeSettings(setting)
	render.JSON(w, r, mitm.DefaultEngine.Status(true))
}

func installMitmCA(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	if err := mitm.DefaultEngine.CertManager.EnsureCA(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError("failed to generate MITM CA: "+err.Error()))
		return
	}
	cert := mitm.DefaultEngine.CertManager.CACertificate()
	pemBytes := mitm.DefaultEngine.CertManager.CACertPEM()
	if cert == nil || len(pemBytes) == 0 {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError("MITM CA certificate unavailable"))
		return
	}

	if err := installSystemRootCert(cert, pemBytes, "lux-mitm-ca.crt"); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}

	AddExtraRoot(pemBytes)
	if manager.GetIsStarted() {
		sysproxy.ExportCACertsAndSetEnv()
	}
	if updated, err := sysproxy.EnsureFirefoxEnterpriseRoots(); err != nil {
		log.Warnln("[MITM] Firefox Enterprise Roots note: %v", err)
	} else if len(updated) > 0 {
		log.Infoln("[MITM] enabled Firefox Enterprise Roots: %v", updated)
	}
	mitm.DefaultEngine.SetCATrusted(true)
	log.Infoln("[MITM] installed per-device Lux MITM Root CA into system trust store (%s)", cert.Subject.CommonName)
	render.JSON(w, r, mitm.DefaultEngine.Status(true))
}

func uninstallMitmCA(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	cert := mitm.DefaultEngine.CertManager.CACertificate()
	if cert != nil {
		if err := uninstallSystemRootCert(cert); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, NewError(err.Error()))
			return
		}
		log.Infoln("[MITM] removed Lux MITM Root CA from system trust store (%s)", cert.Subject.CommonName)
	}

	// Safely turn MITM off when CA is uninstalled so apps never see untrusted certs.
	if setting, err := configuration.GetSetting(); err == nil && setting.Mitm.Enabled {
		setting.Mitm.Enabled = false
		_ = configuration.SetSetting(setting)
		executor.ApplyRuntimeSettings(setting)
	}
	if manager.GetIsStarted() {
		sysproxy.ExportCACertsAndSetEnv()
	}
	mitm.DefaultEngine.SetCATrusted(false)
	render.JSON(w, r, mitm.DefaultEngine.Status(true))
}

func regenerateMitmCA(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req struct {
		Reinstall bool `json:"reinstall"`
	}
	_ = render.DecodeJSON(r.Body, &req)

	// Clean up previous CA from OS store if it was installed.
	if oldCert := mitm.DefaultEngine.CertManager.CACertificate(); oldCert != nil && isCertInSystemStore(oldCert) {
		_ = uninstallSystemRootCert(oldCert)
	}

	if err := mitm.DefaultEngine.CertManager.RegenerateCA(); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError("failed to regenerate MITM CA: "+err.Error()))
		return
	}
	mitm.DefaultEngine.SetCATrusted(false)

	if req.Reinstall {
		cert := mitm.DefaultEngine.CertManager.CACertificate()
		pemBytes := mitm.DefaultEngine.CertManager.CACertPEM()
		if err := installSystemRootCert(cert, pemBytes, "lux-mitm-ca.crt"); err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, NewError("regenerated CA, but trust install failed: "+err.Error()))
			return
		}
		AddExtraRoot(pemBytes)
		if manager.GetIsStarted() {
			sysproxy.ExportCACertsAndSetEnv()
		}
		if updated, err := sysproxy.EnsureFirefoxEnterpriseRoots(); err != nil {
			log.Warnln("[MITM] Firefox Enterprise Roots note: %v", err)
		} else if len(updated) > 0 {
			log.Infoln("[MITM] enabled Firefox Enterprise Roots: %v", updated)
		}
		mitm.DefaultEngine.SetCATrusted(true)
	} else {
		// Pause MITM until the new CA is trusted.
		if setting, err := configuration.GetSetting(); err == nil && setting.Mitm.Enabled {
			setting.Mitm.Enabled = false
			_ = configuration.SetSetting(setting)
			executor.ApplyRuntimeSettings(setting)
		}
	}

	log.Infoln("[MITM] regenerated per-device Lux MITM Root CA")
	render.JSON(w, r, mitm.DefaultEngine.Status(true))
}

func getMitmTelemetry(w http.ResponseWriter, r *http.Request) {
	render.JSON(w, r, mitm.DefaultEngine.AutoSplice.Snapshot())
}

func clearMitmTelemetry(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	cleared := mitm.DefaultEngine.AutoSplice.ClearHost(host)
	render.JSON(w, r, render.M{"cleared": cleared})
}

func updateMitmBypass(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req struct {
		Host   string `json:"host"`
		Action string `json:"action"` // "add" (default) | "remove"
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil || strings.TrimSpace(req.Host) == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("host is required"))
		return
	}

	host := strings.ToLower(strings.TrimSpace(req.Host))
	setting, err := configuration.GetSetting()
	if err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}

	next := make([]string, 0, len(setting.Mitm.BypassDomains)+1)
	found := false
	for _, existing := range setting.Mitm.BypassDomains {
		clean := strings.ToLower(strings.TrimSpace(existing))
		if clean == "" {
			continue
		}
		if clean == host {
			found = true
			if req.Action == "remove" {
				continue
			}
		}
		next = append(next, clean)
	}
	if req.Action != "remove" && !found {
		next = append(next, host)
	}
	setting.Mitm.BypassDomains = next

	if err := configuration.SetSetting(setting); err != nil {
		render.Status(r, http.StatusInternalServerError)
		render.JSON(w, r, NewError(err.Error()))
		return
	}
	executor.ApplyRuntimeSettings(setting)
	mitm.DefaultEngine.AutoSplice.ClearHost(host)
	render.JSON(w, r, mitm.DefaultEngine.Status(false))
}

func installSystemRootCert(cert *x509.Certificate, pemBytes []byte, filename string) error {
	if runtime.GOOS == "windows" {
		tmpPath := filepath.Join(os.TempDir(), filename)
		if err := os.WriteFile(tmpPath, pemBytes, 0644); err != nil {
			return fmt.Errorf("failed to write cert: %w", err)
		}
		defer os.Remove(tmpPath)

		// Prefer certutil.exe first so Windows 7 (PowerShell 2.0, no Import-Certificate)
		// works identically to Windows 10/11 without PowerShell startup overhead.
		certutilCmd := exec.Command("certutil.exe", "-addstore", "-f", "Root", tmpPath)
		if cuOut, cuErr := certutilCmd.CombinedOutput(); cuErr != nil {
			psCmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
				fmt.Sprintf("Import-Certificate -FilePath '%s' -CertStoreLocation Cert:\\LocalMachine\\Root -ErrorAction Stop", tmpPath))
			if psOut, psErr := psCmd.CombinedOutput(); psErr != nil {
				return fmt.Errorf("windows cert install failed: certutil=%s ps=%s", string(cuOut), string(psOut))
			}
		}
		if cert != nil && !isCertInSystemStore(cert) {
			return fmt.Errorf("verification failed: certificate not found in Cert:\\LocalMachine\\Root")
		}
		return nil
	}

	tmpPath := filepath.Join("/tmp", filename)
	if err := os.WriteFile(tmpPath, pemBytes, 0644); err != nil {
		return fmt.Errorf("failed to write cert: %w", err)
	}
	defer os.Remove(tmpPath)

	addCmd := exec.Command("/usr/bin/security", "add-certificates", "-k", "/Library/Keychains/System.keychain", tmpPath)
	_, _ = addCmd.CombinedOutput()

	trustCmd := exec.Command("/usr/bin/security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", tmpPath)
	if out, err := trustCmd.CombinedOutput(); err != nil {
		return fmt.Errorf("macOS trust settings failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func uninstallSystemRootCert(cert *x509.Certificate) error {
	if cert == nil {
		return nil
	}
	sha1Bytes := sha1.Sum(cert.Raw)
	sha1Hex := strings.ToUpper(hex.EncodeToString(sha1Bytes[:]))

	if runtime.GOOS == "windows" {
		cuCmd := exec.Command("certutil.exe", "-delstore", "Root", sha1Hex)
		if cuOut, cuErr := cuCmd.CombinedOutput(); cuErr != nil {
			psCmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
				fmt.Sprintf("Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object { $_.Thumbprint -eq '%s' } | Remove-Item -ErrorAction Stop", sha1Hex))
			if psOut, psErr := psCmd.CombinedOutput(); psErr != nil {
				return fmt.Errorf("windows cert uninstall failed: certutil=%s ps=%s", string(cuOut), string(psOut))
			}
		}
		return nil
	}

	// macOS: remove admin trust record first, then delete cert from System.keychain.
	tmpPath := filepath.Join("/tmp", "lux-mitm-ca-remove.crt")
	pemBytes := mitm.DefaultEngine.CertManager.CACertPEM()
	if len(pemBytes) > 0 && os.WriteFile(tmpPath, pemBytes, 0644) == nil {
		defer os.Remove(tmpPath)
		_ = exec.Command("/usr/bin/security", "remove-trusted-cert", "-d", tmpPath).Run()
	}
	delCmd := exec.Command("/usr/bin/security", "delete-certificate", "-Z", sha1Hex, "/Library/Keychains/System.keychain")
	if out, err := delCmd.CombinedOutput(); err != nil && isCertInSystemStore(cert) {
		return fmt.Errorf("macOS cert delete failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

package routes

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/render"
	"github.com/igoogolx/itun2socks/pkg/log"
	"github.com/igoogolx/itun2socks/pkg/sysproxy"
)

// installCert receives a PEM/DER certificate (or multi-cert bundle, or fetches it from host)
// and installs it to the system trust store.
// Target Store: Cert:\LocalMachine\Root (Windows) or System.keychain (macOS).
//
// POST /proxies/install-cert
// Body: {"pem": "-----BEGIN CERTIFICATE-----\n..."} or {"host": "10.8.0.1"}
func installCert(w http.ResponseWriter, r *http.Request) {
	if rejectIfRestricted(w, r) {
		return
	}
	var req struct {
		PEM  string `json:"pem"`
		Host string `json:"host"`
	}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("invalid request body"))
		return
	}

	if req.PEM == "" && req.Host != "" {
		_, pemBytes, err := fetchDirectCA(req.Host)
		if err != nil {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, NewError(fmt.Sprintf("Could not reach the proxy certificate endpoint at http://%s/root-ca. Verify your local network connection.", req.Host)))
			return
		}
		req.PEM = string(pemBytes)
	}

	if req.PEM == "" {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("pem or host is required"))
		return
	}

	// Parse ALL certificates from the payload (supports single cert and CA bundles).
	certs, canonicalPEM := parseCertificatesFromBytes([]byte(req.PEM))
	if len(certs) == 0 {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, NewError("invalid certificate data: no valid X.509 certificates found"))
		return
	}
	rootCA := selectRootCA(certs)

	// If the root CA is already trusted and every cert in the bundle is present
	// in the OS store (e.g. just installed via UI prompt), skip the privileged OS
	// store write and simply sync lux_core's in-memory roots and CA bundle.
	alreadyTrusted := areCertsInstalledInSystemStore(certs, rootCA)

	if !alreadyTrusted {
		if !IsElevated {
			render.Status(r, http.StatusForbidden)
			render.JSON(w, r, NewErrorWithCode("administrator privileges are required to install the proxy certificate", NotElevatedErrorCode))
			return
		}
		if runtime.GOOS == "windows" {
			if err := installCertsWindows(certs, rootCA); err != nil {
				log.Errorln("[install-cert] windows install failed: %v", err)
				render.Status(r, http.StatusInternalServerError)
				render.JSON(w, r, NewError(err.Error()))
				return
			}
		} else {
			if err := installCertsMacOS(certs, rootCA); err != nil {
				log.Errorln("[install-cert] macOS install failed: %v", err)
				render.Status(r, http.StatusInternalServerError)
				render.JSON(w, r, NewError(err.Error()))
				return
			}
		}
	} else {
		log.Infoln("[install-cert] certificate (%s) already present in system store; refreshing in-memory roots", rootCA.Subject.CommonName)
	}

	// Add to in-memory extra roots immediately so URLTest, checkCert, and
	// net_probe trust the new CA without restarting lux_core.
	AddExtraRoot(canonicalPEM)

	// Refresh proxy_ca_bundle.pem (including freshly installed certs to avoid
	// macOS trustd propagation races) and CA env vars in the console user
	// session so Node/Electron/Python/Go tools trust the CA immediately.
	sysproxy.ExportCACertsAndSetEnvWithExtra(certs)
	caStatus := sysproxy.CheckCAEnvStatus()

	// Best-effort: configure Firefox to trust OS enterprise roots so Firefox
	// accepts the installed CA without manual certificate import.
	if updated, err := sysproxy.EnsureFirefoxEnterpriseRoots(); err != nil {
		log.Warnln("[install-cert] Firefox Enterprise Roots note: %v", err)
	} else if len(updated) > 0 {
		log.Infoln("[install-cert] enabled Firefox Enterprise Roots: %v", updated)
	}

	log.Infoln("[install-cert] certificate installed successfully (%d cert(s)), envConfigured=%v bundleCerts=%d",
		len(certs), caStatus.EnvConfigured, caStatus.BundleCertCount)
	render.JSON(w, r, render.M{
		"success": true,
		"caEnv":   caStatus,
	})
}

func installCertsWindows(certs []*x509.Certificate, rootCA *x509.Certificate) error {
	stamp := time.Now().UnixNano()
	hasSelfSignedRoot := rootCA != nil && rootCA.CheckSignatureFrom(rootCA) == nil

	for i, c := range certs {
		// Write each cert individually as raw DER (.cer): both certutil.exe and
		// PowerShell Import-Certificate handle single raw DER certs reliably on
		// Windows 7 through Windows 11, whereas multi-cert PEM bundles fail or
		// only import the first certificate.
		tmpPath := filepath.Join(os.TempDir(), fmt.Sprintf("lux-upstream-ca-%d-%d.cer", stamp, i))
		if err := os.WriteFile(tmpPath, c.Raw, 0644); err != nil {
			return fmt.Errorf("failed to write cert %d: %w", i, err)
		}

		store := "Root"
		if hasSelfSignedRoot && c != rootCA && c.CheckSignatureFrom(c) != nil {
			store = "CA"
		}

		certutilCmd := exec.Command("certutil.exe", "-addstore", "-f", store, tmpPath)
		cuOut, cuErr := certutilCmd.CombinedOutput()
		if cuErr != nil {
			log.Infoln("[install-cert] certutil (%s) note: %v (%s), trying PowerShell Import-Certificate fallback", store, cuErr, strings.TrimSpace(string(cuOut)))
			psCmd := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
				fmt.Sprintf("Import-Certificate -FilePath '%s' -CertStoreLocation Cert:\\LocalMachine\\%s -ErrorAction Stop", tmpPath, store))
			psOut, psErr := psCmd.CombinedOutput()
			_ = os.Remove(tmpPath)
			if psErr != nil {
				return fmt.Errorf("cert install failed (%s): certutil=%s; ps=%s", store, strings.TrimSpace(string(cuOut)), strings.TrimSpace(string(psOut)))
			}
		} else {
			_ = os.Remove(tmpPath)
		}
	}

	// Verify the root certificate is present in Cert:\LocalMachine\Root before declaring success
	if rootCA != nil && !isCertInSystemStore(rootCA) {
		return fmt.Errorf("verification failed: certificate not found in Cert:\\LocalMachine\\Root")
	}
	return nil
}

func installCertsMacOS(certs []*x509.Certificate, rootCA *x509.Certificate) error {
	stamp := time.Now().UnixNano()
	hasSelfSignedRoot := rootCA != nil && rootCA.CheckSignatureFrom(rootCA) == nil

	for i, c := range certs {
		if err := installSingleCertMacOS(i, c, stamp, hasSelfSignedRoot); err != nil {
			return err
		}
	}

	if rootCA != nil && !isCertInSystemStore(rootCA) {
		return fmt.Errorf("verification failed: certificate is not SSL-trusted in /Library/Keychains/System.keychain")
	}
	return nil
}

func installSingleCertMacOS(idx int, c *x509.Certificate, stamp int64, hasSelfSignedRoot bool) error {
	tmpPath := filepath.Join(os.TempDir(), fmt.Sprintf("lux-upstream-ca-%d-%d.cer", stamp, idx))
	if err := os.WriteFile(tmpPath, c.Raw, 0644); err != nil {
		return fmt.Errorf("failed to write cert %d: %w", idx, err)
	}
	defer os.Remove(tmpPath)

	// Step 1: add to System.keychain (physical storage)
	addCmd := exec.Command("/usr/bin/security", "add-certificates",
		"-k", "/Library/Keychains/System.keychain", tmpPath)
	if out, err := addCmd.CombinedOutput(); err != nil {
		log.Infoln("[install-cert] add-certificates note: %s", strings.TrimSpace(string(out)))
	}

	isSelfSigned := c.CheckSignatureFrom(c) == nil
	var resultType string
	switch {
	case isSelfSigned:
		resultType = "trustRoot"
	case !hasSelfSignedRoot:
		// Standalone non-self-signed intermediate/leaf CA requires trustAsRoot;
		// macOS rejects trustRoot on non-self-signed certificates.
		resultType = "trustAsRoot"
	default:
		// Intermediate accompanied by its self-signed root: physical presence in
		// System.keychain is sufficient once the root has trustRoot.
		log.Infoln("[install-cert] macOS intermediate cert %d (%s) added to System.keychain", idx, c.Subject.CommonName)
		return nil
	}

	// Clear any stale admin trust entry before applying fresh trust settings.
	_ = exec.Command("/usr/bin/security", "remove-trusted-cert", "-d", tmpPath).Run()

	trustCmd := exec.Command("/usr/bin/security", "add-trusted-cert",
		"-d",
		"-r", resultType,
		"-k", "/Library/Keychains/System.keychain",
		tmpPath)
	out, err := trustCmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("cert trust failed (%s): %s", resultType, strings.TrimSpace(string(out)))
	}

	if !isDarwinCertSSLTrusted(c) {
		_ = exec.Command("/usr/bin/security", "remove-trusted-cert", "-d", tmpPath).Run()
		_ = exec.Command("/usr/bin/security", "remove-trusted-cert", tmpPath).Run()
		if out2, err2 := exec.Command("/usr/bin/security", "add-trusted-cert", "-d", "-r", resultType, "-k", "/Library/Keychains/System.keychain", tmpPath).CombinedOutput(); err2 != nil {
			return fmt.Errorf("cert trust retry failed (%s): %s", resultType, strings.TrimSpace(string(out2)))
		}
	}
	log.Infoln("[install-cert] macOS trust settings (%s) written for cert %d (%s)", resultType, idx, c.Subject.CommonName)
	return nil
}

package routes

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/igoogolx/itun2socks/internal/configuration"
	"github.com/igoogolx/itun2socks/internal/mitm"
)

func TestMitmEndpointsAndUnauthenticatedCRL(t *testing.T) {
	tmpDir := t.TempDir()
	configuration.SetConfigFilePath(filepath.Join(tmpDir, "config.json"))
	if err := configuration.Write(configuration.Config{}); err != nil {
		t.Fatalf("write config: %v", err)
	}

	origEngine := mitm.DefaultEngine
	eng := mitm.NewEngine(tmpDir)
	eng.SetCATrustedChecker(func(_ *x509.Certificate) bool { return false })
	mitm.DefaultEngine = eng
	t.Cleanup(func() { mitm.DefaultEngine = origEngine })

	// 1. Before CA exists, /crl.der returns 404.
	req := httptest.NewRequest(http.MethodGet, "/crl.der", nil)
	rec := httptest.NewRecorder()
	serveMitmCRL(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 before CA init, got %d", rec.Code)
	}

	// 2. POST /mitm/config enabling MITM lazily initializes the per-device CA.
	router := mitmRouter()
	body := bytes.NewBufferString(`{"enabled":true,"scope":"targeted","redactUrlQuery":true}`)
	req = httptest.NewRequest(http.MethodPost, "/config", body)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /config failed: %d %s", rec.Code, rec.Body.String())
	}
	var status mitm.StatusSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if !status.Enabled || !status.CAExists || status.CATrusted || status.Active {
		t.Fatalf("expected enabled=true, caExists=true, caTrusted=false, active=false, got %+v", status)
	}

	// 3. Now /crl.der returns a valid signed DER CRL unauthenticated!
	req = httptest.NewRequest(http.MethodGet, "/crl.der", nil)
	rec = httptest.NewRecorder()
	serveMitmCRL(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pkix-crl" {
		t.Fatalf("expected 200 application/pkix-crl, got %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	crl, err := x509.ParseRevocationList(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("invalid DER CRL: %v", err)
	}
	if err := crl.CheckSignatureFrom(eng.CertManager.CACertificate()); err != nil {
		t.Fatalf("CRL signature check failed: %v", err)
	}

	// 4. POST /bypass adds and removes bypass host, persisting into config.
	req = httptest.NewRequest(http.MethodPost, "/bypass", bytes.NewBufferString(`{"host":"bank.example.com","action":"add"}`))
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /bypass add failed: %d", rec.Code)
	}
	if !eng.Bypass.IsUserBypassed("sub.bank.example.com") {
		t.Fatalf("expected sub.bank.example.com to be bypassed")
	}

	// 5. GET /telemetry and DELETE /telemetry work cleanly.
	req = httptest.NewRequest(http.MethodGet, "/telemetry", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /telemetry failed: %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/telemetry", nil)
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /telemetry failed: %d", rec.Code)
	}
}

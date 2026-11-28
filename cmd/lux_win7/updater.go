package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultAppcastURL is the stable Lux appcast feed (matches lux/lib/const/const.dart).
	DefaultAppcastURL = "https://drive.usercontent.google.com/download?id=1jf-8thv_VVPIQ3k_n83UhygzEKkydI2p&export=download&confirm=t"

	// DefaultBetaAppcastURL is the beta/latest Lux appcast feed (matches lux/lib/const/const.dart).
	DefaultBetaAppcastURL = "https://drive.usercontent.google.com/download?id=1pvAmSjnhkf7tJbWetNj_hiNbjRhNPkyj&export=download&confirm=t"

	// ReleasesPageURL is the fallback downloads portal when no direct Windows installer URL is present.
	ReleasesPageURL = "https://download.lux.here.now/"

	// DefaultLocalProxyAddr is the default local HTTP proxy exposed by lux_core when connected.
	DefaultLocalProxyAddr = "http://127.0.0.1:1090"

	maxAppcastBodyBytes = 1 << 20 // 1 MiB safety cap
)

// AppcastPlatform describes a single OS download entry inside appcast.json / appcast-beta.json.
type AppcastPlatform struct {
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
	Version string `json:"version"`
}

// Appcast represents the JSON schema of appcast.json and appcast-beta.json.
type Appcast struct {
	Version string          `json:"version"`
	Channel string          `json:"channel"`
	Notes   string          `json:"notes"`
	MacOS   AppcastPlatform `json:"macOS"`
	Windows AppcastPlatform `json:"windows"`
}

// WindowsVersion returns the effective Windows release version, preferring the
// per-platform windows.version field and falling back to the top-level version.
func (a *Appcast) WindowsVersion() string {
	if a == nil {
		return ""
	}
	if v := strings.TrimSpace(a.Windows.Version); v != "" {
		return v
	}
	return strings.TrimSpace(a.Version)
}

// UpdateAvailable describes a newer Windows release discovered from an appcast feed.
type UpdateAvailable struct {
	Version        string
	CurrentVersion string
	Channel        string
	Notes          string
	DownloadURL    string
	SHA256         string
	Size           int64
}

// ParseAppcast parses raw appcast JSON bytes into a validated Appcast struct.
func ParseAppcast(data []byte) (*Appcast, error) {
	if len(data) == 0 {
		return nil, errors.New("empty appcast payload")
	}
	var a Appcast
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("parse appcast json: %w", err)
	}
	a.Version = strings.TrimSpace(a.Version)
	a.Channel = strings.ToLower(strings.TrimSpace(a.Channel))
	if a.Channel == "" {
		a.Channel = "stable"
	}
	a.Notes = strings.TrimSpace(a.Notes)
	a.Windows.Version = strings.TrimSpace(a.Windows.Version)
	a.Windows.URL = strings.TrimSpace(a.Windows.URL)
	a.Windows.SHA256 = strings.ToLower(strings.TrimSpace(a.Windows.SHA256))
	a.MacOS.Version = strings.TrimSpace(a.MacOS.Version)
	a.MacOS.URL = strings.TrimSpace(a.MacOS.URL)
	a.MacOS.SHA256 = strings.ToLower(strings.TrimSpace(a.MacOS.SHA256))

	if a.WindowsVersion() == "" && a.MacOS.Version == "" {
		return nil, errors.New("appcast missing version")
	}
	return &a, nil
}

type parsedSemver struct {
	core []int
	pre  []string
}

func parseSemver(raw string) (parsedSemver, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return parsedSemver{}, false
	}
	// Strip build metadata (+...)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var prePart string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prePart = s[idx+1:]
		s = s[:idx]
	}
	if s == "" {
		return parsedSemver{}, false
	}
	parts := strings.Split(s, ".")
	core := make([]int, len(parts))
	for i, p := range parts {
		if p == "" {
			return parsedSemver{}, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return parsedSemver{}, false
		}
		core[i] = n
	}
	var pre []string
	if prePart != "" {
		pre = strings.Split(prePart, ".")
	}
	return parsedSemver{core: core, pre: pre}, true
}

func isValidSemver(v string) bool {
	_, ok := parseSemver(v)
	return ok
}

// CompareSemver compares two semantic version strings (e.g. "1.50.143" vs "1.50.144",
// "1.51.0" vs "1.50.99", optional leading "v", "+build", and "-prerelease").
// Returns -1 if a < b, 0 if a == b, and 1 if a > b.
func CompareSemver(a, b string) int {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA && !okB {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	if !okA {
		return -1
	}
	if !okB {
		return 1
	}

	maxLen := len(pa.core)
	if len(pb.core) > maxLen {
		maxLen = len(pb.core)
	}
	for i := 0; i < maxLen; i++ {
		va, vb := 0, 0
		if i < len(pa.core) {
			va = pa.core[i]
		}
		if i < len(pb.core) {
			vb = pb.core[i]
		}
		if va < vb {
			return -1
		}
		if va > vb {
			return 1
		}
	}

	// SemVer 2.0.0 prerelease precedence: release > prerelease.
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0
	}
	if len(pa.pre) == 0 {
		return 1
	}
	if len(pb.pre) == 0 {
		return -1
	}

	minPre := len(pa.pre)
	if len(pb.pre) < minPre {
		minPre = len(pb.pre)
	}
	for i := 0; i < minPre; i++ {
		ia, ib := pa.pre[i], pb.pre[i]
		if ia == ib {
			continue
		}
		na, errA := strconv.Atoi(ia)
		nb, errB := strconv.Atoi(ib)
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			return 1
		case errA == nil && errB != nil:
			// Numeric identifiers always have lower precedence than non-numeric.
			return -1
		case errA != nil && errB == nil:
			return 1
		default:
			if ia < ib {
				return -1
			}
			return 1
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1
	}
	if len(pa.pre) > len(pb.pre) {
		return 1
	}
	return 0
}

func isSafeHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	return (scheme == "https" || scheme == "http") && u.Host != ""
}

// NewUpdateHTTPClient builds an HTTP client for fetching appcast metadata.
// When proxyAddr is non-empty (e.g. "http://127.0.0.1:1090"), requests route
// through that proxy; otherwise they connect directly (bypassing any stale
// system proxy settings).
func NewUpdateHTTPClient(proxyAddr string, insecureSkipVerify bool) *http.Client {
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 12 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // fallback only when corporate MITM / legacy Win7 roots fail verification
		},
		Proxy: nil,
	}
	if strings.TrimSpace(proxyAddr) != "" {
		if pu, err := url.Parse(strings.TrimSpace(proxyAddr)); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Timeout:   15 * time.Second,
		Transport: tr,
	}
}

func appendCacheBust(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	if strings.EqualFold(u.Hostname(), "drive.usercontent.google.com") {
		q := u.Query()
		q.Set("_t", strconv.FormatInt(time.Now().UnixMilli(), 10))
		u.RawQuery = q.Encode()
		return u.String()
	}
	return rawURL
}

func fetchSingleAppcast(client *http.Client, rawURL, currentVersion string) (*Appcast, error) {
	fetchURL := appendCacheBust(rawURL)
	req, err := http.NewRequest(http.MethodGet, fetchURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set("Pragma", "no-cache")
	req.Header.Set("User-Agent", "Lux-Win7-Updater/"+strings.TrimPrefix(strings.TrimSpace(currentVersion), "v"))

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("appcast HTTP %d from %s", resp.StatusCode, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAppcastBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read appcast body: %w", err)
	}
	return ParseAppcast(body)
}

// CheckForUpdate fetches each appcast URL using client, parses the response,
// compares the Windows release version against currentVersion, and returns the
// newest available update (preferring stable on version ties) or nil if up to date.
func CheckForUpdate(client *http.Client, currentVersion string, urls []string) (*UpdateAvailable, error) {
	currentVersion = strings.TrimSpace(currentVersion)
	if !isValidSemver(currentVersion) {
		return nil, fmt.Errorf("invalid current version %q", currentVersion)
	}
	if len(urls) == 0 {
		return nil, errors.New("no appcast URLs provided")
	}
	if client == nil {
		client = NewUpdateHTTPClient("", false)
	}

	var (
		best         *UpdateAvailable
		successCount int
		lastErr      error
	)

	for _, u := range urls {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		appcast, err := fetchSingleAppcast(client, u, currentVersion)
		if err != nil {
			lastErr = err
			continue
		}
		successCount++

		latest := appcast.WindowsVersion()
		if !isValidSemver(latest) {
			continue
		}

		// Skip macOS-only feeds that omit both windows.url and windows.version.
		if appcast.Windows.URL == "" && appcast.MacOS.URL != "" && appcast.Windows.Version == "" {
			continue
		}

		if CompareSemver(latest, currentVersion) <= 0 {
			continue
		}

		dlURL := ReleasesPageURL
		if isSafeHTTPURL(appcast.Windows.URL) {
			dlURL = appcast.Windows.URL
		}
		cand := &UpdateAvailable{
			Version:        strings.TrimPrefix(strings.TrimPrefix(latest, "v"), "V"),
			CurrentVersion: strings.TrimPrefix(strings.TrimPrefix(currentVersion, "v"), "V"),
			Channel:        appcast.Channel,
			Notes:          appcast.Notes,
			DownloadURL:    dlURL,
			SHA256:         appcast.Windows.SHA256,
			Size:           appcast.Windows.Size,
		}

		if best == nil {
			best = cand
			continue
		}
		cmp := CompareSemver(cand.Version, best.Version)
		if cmp > 0 || (cmp == 0 && cand.Channel == "stable" && best.Channel != "stable") {
			best = cand
		}
	}

	if successCount == 0 {
		if lastErr == nil {
			lastErr = errors.New("no valid appcast URLs")
		}
		return nil, lastErr
	}
	return best, nil
}

func isCertError(err error) bool {
	if err == nil {
		return false
	}
	var (
		unknownAuth x509.UnknownAuthorityError
		certInvalid x509.CertificateInvalidError
		hostErr     x509.HostnameError
		sysRootsErr x509.SystemRootsError
	)
	if errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "x509:") || strings.Contains(msg, "certificate")
}

// CheckForUpdateWithFallback mirrors the desktop updater transport strategy:
// when Lux is connected, try via the local Lux HTTP proxy (127.0.0.1:1090 by
// default) first, then fall back to a direct connection. System roots are used
// first; only on TLS verification failure (corporate MITM proxy or outdated
// Windows 7 root store) does it retry tolerating MITM certificates for the
// JSON metadata check.
func CheckForUpdateWithFallback(currentVersion string, urls []string, connected bool, proxyAddr string) (*UpdateAvailable, error) {
	if !isValidSemver(currentVersion) {
		return nil, fmt.Errorf("invalid current version %q", currentVersion)
	}

	var lastErr error
	if connected {
		addr := strings.TrimSpace(proxyAddr)
		if addr == "" {
			addr = DefaultLocalProxyAddr
		}
		upd, err := CheckForUpdate(NewUpdateHTTPClient(addr, false), currentVersion, urls)
		if err == nil {
			return upd, nil
		}
		lastErr = err
		if isCertError(err) {
			upd, err = CheckForUpdate(NewUpdateHTTPClient(addr, true), currentVersion, urls)
			if err == nil {
				return upd, nil
			}
			lastErr = err
		}
	}

	upd, err := CheckForUpdate(NewUpdateHTTPClient("", false), currentVersion, urls)
	if err == nil {
		return upd, nil
	}
	lastErr = err
	if isCertError(err) {
		upd, err = CheckForUpdate(NewUpdateHTTPClient("", true), currentVersion, urls)
		if err == nil {
			return upd, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// ResolveAppcastURLs returns the appcast URLs to check, respecting optional
// customAppcastUrl / betaUpdatesEnabled overrides in <homeDir>/lux_prefs.json.
func ResolveAppcastURLs(homeDir string) []string {
	if strings.TrimSpace(homeDir) != "" {
		raw, err := os.ReadFile(filepath.Join(homeDir, "lux_prefs.json"))
		if err == nil {
			var prefs struct {
				CustomAppcastURL   string `json:"customAppcastUrl"`
				BetaUpdatesEnabled *bool  `json:"betaUpdatesEnabled"`
			}
			if json.Unmarshal(raw, &prefs) == nil {
				if isSafeHTTPURL(prefs.CustomAppcastURL) {
					return []string{strings.TrimSpace(prefs.CustomAppcastURL)}
				}
				if prefs.BetaUpdatesEnabled != nil && !*prefs.BetaUpdatesEnabled {
					return []string{DefaultAppcastURL}
				}
			}
		}
	}
	return []string{DefaultAppcastURL, DefaultBetaAppcastURL}
}

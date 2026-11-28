package mitm

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// FormatURLForLog formats rawURL for Lux's log viewer, redacting query-string
// values (?secret=123 -> ?…) when redactQuery is true to protect tokens/PII.
func FormatURLForLog(rawURL string, redactQuery bool) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		if redactQuery {
			if idx := strings.IndexByte(rawURL, '?'); idx >= 0 {
				return rawURL[:idx] + "?…"
			}
		}
		return rawURL
	}
	u.Fragment = ""
	if redactQuery && u.RawQuery != "" {
		u.RawQuery = ""
		return u.String() + "?…"
	}
	return u.String()
}

// BuildBlockPageHTML renders a clean, Obsidian/Porcelain Lux-styled HTML 403
// block page showing which URL rule blocked the request.
func BuildBlockPageHTML(ruleDesc, displayURL, method string) string {
	escRule := html.EscapeString(strings.TrimSpace(ruleDesc))
	if escRule == "" {
		escRule = "URL Rule (REJECT)"
	}
	escURL := html.EscapeString(strings.TrimSpace(displayURL))
	escMethod := html.EscapeString(strings.TrimSpace(method))
	if escMethod == "" {
		escMethod = "GET"
	}
	ts := time.Now().Format("2006-01-02 15:04:05 MST")

	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Blocked by Lux Rule</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #f6f7f9;
      --card: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --code-bg: #f1f5f9;
      --accent: #dc2626;
      --accent-soft: rgba(220, 38, 38, 0.10);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b0e14;
        --card: #131823;
        --border: #232b3b;
        --text: #f1f5f9;
        --muted: #94a3b8;
        --code-bg: #0c1018;
        --accent: #f87171;
        --accent-soft: rgba(248, 113, 113, 0.14);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
    }
    .card {
      width: 100%%;
      max-width: 560px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 28px 30px;
      box-shadow: 0 20px 45px rgba(0, 0, 0, 0.16);
    }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      background: var(--accent-soft);
      color: var(--accent);
      font-size: 12px;
      font-weight: 600;
      letter-spacing: 0.02em;
      text-transform: uppercase;
      margin-bottom: 14px;
    }
    h1 {
      margin: 0 0 8px;
      font-size: 21px;
      font-weight: 700;
      letter-spacing: -0.01em;
    }
    p {
      margin: 0 0 18px;
      color: var(--muted);
      font-size: 14px;
      line-height: 1.55;
    }
    .meta {
      background: var(--code-bg);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px 16px;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12.5px;
      line-height: 1.6;
      word-break: break-all;
    }
    .meta-row { margin: 4px 0; }
    .meta-label { color: var(--muted); }
    .meta-rule { color: var(--accent); font-weight: 600; }
    .footer {
      margin-top: 18px;
      padding-top: 12px;
      border-top: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      font-size: 12px;
      color: var(--muted);
    }
  </style>
</head>
<body>
  <main class="card">
    <div class="badge">Lux URL Rule &bull; 403 Forbidden</div>
    <h1>Access Blocked</h1>
    <p>This request matched a local Lux URL block rule and was stopped before reaching the remote server.</p>
    <div class="meta">
      <div class="meta-row"><span class="meta-label">Rule:</span> <span class="meta-rule">%s</span></div>
      <div class="meta-row"><span class="meta-label">Request:</span> %s %s</div>
    </div>
    <div class="footer">
      <span>Lux Local HTTPS Inspection</span>
      <span>%s</span>
    </div>
  </main>
</body>
</html>`, escRule, escMethod, escURL, html.EscapeString(ts))
}

// WriteH1BlockResponse writes a complete HTTP/1.1 403 block page to w.
func WriteH1BlockResponse(w io.Writer, ruleDesc, displayURL, method string) {
	body := BuildBlockPageHTML(ruleDesc, displayURL, method)
	resp := fmt.Sprintf(
		"HTTP/1.1 403 Forbidden\r\n"+
			"Content-Type: text/html; charset=utf-8\r\n"+
			"Content-Length: %d\r\n"+
			"Cache-Control: no-store\r\n"+
			"X-Lux-Blocked: 1\r\n"+
			"Connection: close\r\n\r\n%s",
		len(body), body,
	)
	_, _ = io.WriteString(w, resp)
}

// WriteH2BlockResponse writes a complete HTTP/2 403 block page to w.
func WriteH2BlockResponse(w http.ResponseWriter, ruleDesc, displayURL, method string) {
	body := BuildBlockPageHTML(ruleDesc, displayURL, method)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Lux-Blocked", "1")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, body)
}

// BuildPlainHTTPBlockResponse returns an *http.Response with Lux's 403 block page
// (used by the plain HTTP proxy listener when a URL-* -> REJECT rule matches).
func BuildPlainHTTPBlockResponse(req *http.Request, ruleDesc, displayURL string) *http.Response {
	method := http.MethodGet
	proto := "HTTP/1.1"
	major, minor := 1, 1
	if req != nil {
		if req.Method != "" {
			method = req.Method
		}
		if req.Proto != "" {
			proto = req.Proto
			major = req.ProtoMajor
			minor = req.ProtoMinor
		}
	}
	body := BuildBlockPageHTML(ruleDesc, displayURL, method)
	hdr := make(http.Header)
	hdr.Set("Content-Type", "text/html; charset=utf-8")
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Lux-Blocked", "1")
	return &http.Response{
		Status:        "403 Forbidden",
		StatusCode:    http.StatusForbidden,
		Proto:         proto,
		ProtoMajor:    major,
		ProtoMinor:    minor,
		Header:        hdr,
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// IsUpstreamHTTPProxyDenial detects when an upstream proxy (Squid, OpenSWG,
// FortiGate, Zscaler, etc.) returned a 403/405/407 block or auth page INSIDE
// an inspected HTTP/HTTPS connection.
func IsUpstreamHTTPProxyDenial(resp *http.Response) (bool, string) {
	if resp == nil {
		return false, ""
	}
	var hints []string
	for _, key := range []string{
		"X-Squid-Error",
		"X-Block-Reason",
		"X-OpenSWG-Rule",
		"X-Swg-Rule",
		"X-Denied-Reason",
		"X-Category",
	} {
		if v := strings.TrimSpace(resp.Header.Get(key)); v != "" {
			if key == "X-Squid-Error" {
				hints = append(hints, v)
			} else {
				hints = append(hints, key+"="+v)
			}
		}
	}

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return true, strings.Join(hints, ", ")
	}
	if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusMethodNotAllowed {
		return false, ""
	}
	if len(hints) > 0 {
		return true, strings.Join(hints, ", ")
	}
	server := strings.ToLower(resp.Header.Get("Server") + " " + resp.Header.Get("Via"))
	for _, kw := range []string{"squid", "proxy", "openswg", "forti", "bluecoat", "zscaler", "netskope", "mwg"} {
		if strings.Contains(server, kw) {
			if srv := strings.TrimSpace(resp.Header.Get("Server")); srv != "" {
				return true, srv
			}
			return true, strings.TrimSpace(resp.Header.Get("Via"))
		}
	}
	return false, ""
}

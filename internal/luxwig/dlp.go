package luxwig

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// MaxDLPInspectBodyBytes caps HTTP request/response body inspection to 1 MB so
// large uploads/downloads never exhaust RAM.
const MaxDLPInspectBodyBytes = 1 << 20

const dlpRedactionReplacement = "[REDACTED]"

// DLPRule inspects HTTP requests, HTTP responses, and WebSocket text frames for
// sensitive patterns, blocked file extensions, or disallowed content types.
type DLPRule struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Directions        []string `json:"directions"` // "request" | "response" | "ws_client" | "ws_server"
	HostSuffixes      []string `json:"hostSuffixes"`
	ContentTypes      []string `json:"contentTypes"`
	BlockedExtensions []string `json:"blockedExtensions"`
	Patterns          []string `json:"patterns"`
	Action            string   `json:"action"` // "block" | "redact" | "audit"
	Message           string   `json:"message"`
	SyntheticReply    string   `json:"syntheticReply,omitempty"`
	Enabled           bool     `json:"enabled"`
}

// DLPVerdict describes the decision produced by inspecting an HTTP request or response.
type DLPVerdict struct {
	Matched  bool   `json:"matched"`
	Action   string `json:"action,omitempty"` // "block" | "redact" | "audit"
	RuleID   string `json:"ruleId,omitempty"`
	RuleName string `json:"ruleName,omitempty"`
	Message  string `json:"message,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

// WSVerdict mirrors mitm.WSFrameVerdict without importing internal/mitm.
type WSVerdict struct {
	Block            bool
	Reason           string
	SyntheticReply   []byte
	RewrittenPayload []byte
}

type compiledDLPRule struct {
	raw           DLPRule
	action        string
	directions    map[string]struct{}
	contentTypes  []string
	blockedExts   []string
	regexes       []*regexp.Regexp
	hasWildcard   bool
	hasExplicit   bool
}

type dlpMatchEvent struct {
	Kind   string
	RuleID string
	Action string
	Detail string
}

var multipartFilenameRE = regexp.MustCompile(`(?i)filename\*?=\s*(?:"([^"]+)"|([^;\r\n]+))`)

func compileDLPRules(rules []DLPRule) ([]compiledDLPRule, error) {
	compiled := make([]compiledDLPRule, 0, len(rules))
	for _, r := range rules {
		action := strings.ToLower(strings.TrimSpace(r.Action))
		if action == "" {
			action = "audit"
		}
		if action != "block" && action != "redact" && action != "audit" {
			return nil, fmt.Errorf("%w: dlp rule %q invalid action %q", ErrInvalidConfig, r.ID, r.Action)
		}

		dirs := make(map[string]struct{}, len(r.Directions))
		for _, d := range r.Directions {
			norm := strings.ToLower(strings.TrimSpace(d))
			if norm != "" {
				dirs[norm] = struct{}{}
			}
		}

		cts := make([]string, 0, len(r.ContentTypes))
		for _, ct := range r.ContentTypes {
			if norm := strings.ToLower(strings.TrimSpace(ct)); norm != "" {
				cts = append(cts, norm)
			}
		}

		exts := make([]string, 0, len(r.BlockedExtensions))
		for _, ext := range r.BlockedExtensions {
			norm := strings.ToLower(strings.TrimSpace(ext))
			if norm == "" {
				continue
			}
			if !strings.HasPrefix(norm, ".") {
				norm = "." + norm
			}
			exts = append(exts, norm)
		}

		regs := make([]*regexp.Regexp, 0, len(r.Patterns))
		for _, p := range r.Patterns {
			if strings.TrimSpace(p) == "" {
				continue
			}
			re, err := regexp.Compile(p)
			if err != nil {
				return nil, fmt.Errorf("%w: dlp rule %q invalid regex %q: %v", ErrInvalidConfig, r.ID, p, err)
			}
			regs = append(regs, re)
		}

		hasWildcard := len(r.HostSuffixes) == 0
		hasExplicit := false
		for _, s := range r.HostSuffixes {
			norm := normalizeHostSuffix(s)
			if norm == "*" {
				hasWildcard = true
			} else if norm != "" {
				hasExplicit = true
			}
		}

		compiled = append(compiled, compiledDLPRule{
			raw:          r,
			action:       action,
			directions:   dirs,
			contentTypes: cts,
			blockedExts:  exts,
			regexes:      regs,
			hasWildcard:  hasWildcard,
			hasExplicit:  hasExplicit,
		})
	}
	return compiled, nil
}

func (c *compiledDLPRule) matchesDirection(dir string) bool {
	if len(c.directions) == 0 {
		return true
	}
	_, ok := c.directions[dir]
	return ok
}

func (c *compiledDLPRule) matchesHost(host string) bool {
	return hostMatchesAnySuffix(host, c.raw.HostSuffixes, true)
}

func (c *compiledDLPRule) matchesContentType(ct string) bool {
	if len(c.contentTypes) == 0 {
		return true
	}
	norm := strings.ToLower(strings.TrimSpace(ct))
	if norm == "" {
		return false
	}
	// Strip MIME parameters (e.g. "; charset=utf-8") for clean prefix/exact checks.
	base := norm
	if idx := strings.IndexByte(base, ';'); idx >= 0 {
		base = strings.TrimSpace(base[:idx])
	}
	for _, want := range c.contentTypes {
		if base == want || strings.HasPrefix(base, want) || strings.Contains(norm, want) {
			return true
		}
	}
	return false
}

func (c *compiledDLPRule) matchBlockedExtension(filenames []string) string {
	if len(c.blockedExts) == 0 || len(filenames) == 0 {
		return ""
	}
	for _, fn := range filenames {
		lower := strings.ToLower(strings.TrimSpace(fn))
		if lower == "" {
			continue
		}
		for _, ext := range c.blockedExts {
			if strings.HasSuffix(lower, ext) {
				return fn
			}
		}
	}
	return ""
}

type readCloserWrapper struct {
	io.Reader
	io.Closer
}

func inspectHTTPRequest(rules []compiledDLPRule, req *http.Request) (DLPVerdict, []dlpMatchEvent) {
	if req == nil || len(rules) == 0 {
		return DLPVerdict{}, nil
	}
	host := requestHost(req)
	reqCT := req.Header.Get("Content-Type")

	// Filter candidate rules for direction="request", host, and Content-Type before touching body.
	var candidates []*compiledDLPRule
	needBody := false
	for i := range rules {
		r := &rules[i]
		if !r.raw.Enabled || !r.matchesDirection("request") || !r.matchesHost(host) {
			continue
		}
		if !r.matchesContentType(reqCT) {
			continue
		}
		candidates = append(candidates, r)
		if len(r.regexes) > 0 || (len(r.blockedExts) > 0 && strings.Contains(strings.ToLower(reqCT), "multipart/")) {
			needBody = true
		}
	}
	if len(candidates) == 0 {
		return DLPVerdict{}, nil
	}

	var (
		origBody      io.ReadCloser
		bodyBuf       []byte
		bodyRead      bool
		origBodyLen   int
		bodyRedacted  bool
	)
	if needBody && req.Body != nil && req.Body != http.NoBody && shouldInspectRequestBody(req) {
		origBody = req.Body
		var readErr error
		bodyBuf, readErr = io.ReadAll(io.LimitReader(origBody, MaxDLPInspectBodyBytes))
		if readErr == nil {
			bodyRead = true
			origBodyLen = len(bodyBuf)
		}
	}

	filenames := extractRequestFilenames(req, bodyBuf)
	var (
		finalVerdict DLPVerdict
		events       []dlpMatchEvent
	)

	for _, r := range candidates {
		matchedDetail := ""

		// 1. Check blocked extensions (URL path, Content-Disposition, multipart filename).
		if matchedFile := r.matchBlockedExtension(filenames); matchedFile != "" {
			matchedDetail = fmt.Sprintf("blocked extension in request filename %q", matchedFile)
		}

		// 2. Check regex patterns against bounded body.
		if matchedDetail == "" && len(r.regexes) > 0 && len(bodyBuf) > 0 {
			for _, re := range r.regexes {
				if re.Match(bodyBuf) {
					matchedDetail = fmt.Sprintf("matched pattern %q in request body", re.String())
					break
				}
			}
		}

		// 3. Content-Type-only rule (no extensions and no patterns, but ContentTypes matched above).
		if matchedDetail == "" && len(r.blockedExts) == 0 && len(r.regexes) == 0 && len(r.contentTypes) > 0 {
			matchedDetail = fmt.Sprintf("matched request content-type %q", reqCT)
		}

		if matchedDetail == "" {
			continue
		}

		switch r.action {
		case "block":
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_block",
				RuleID: r.raw.ID,
				Action: "block",
				Detail: matchedDetail,
			})
			if bodyRead && origBody != nil {
				req.Body = readCloserWrapper{
					Reader: io.MultiReader(bytes.NewReader(bodyBuf), origBody),
					Closer: origBody,
				}
			}
			return DLPVerdict{
				Matched:  true,
				Action:   "block",
				RuleID:   r.raw.ID,
				RuleName: r.raw.Name,
				Message:  r.raw.Message,
				Detail:   matchedDetail,
			}, events

		case "redact":
			if len(r.regexes) > 0 && len(bodyBuf) > 0 {
				nextBuf := bodyBuf
				for _, re := range r.regexes {
					nextBuf = re.ReplaceAll(nextBuf, []byte(dlpRedactionReplacement))
				}
				if !bytes.Equal(nextBuf, bodyBuf) {
					bodyBuf = nextBuf
					bodyRedacted = true
				}
			}
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_redact",
				RuleID: r.raw.ID,
				Action: "redact",
				Detail: matchedDetail,
			})
			if !finalVerdict.Matched || finalVerdict.Action == "audit" {
				finalVerdict = DLPVerdict{
					Matched:  true,
					Action:   "redact",
					RuleID:   r.raw.ID,
					RuleName: r.raw.Name,
					Message:  r.raw.Message,
					Detail:   matchedDetail,
				}
			}

		default: // "audit"
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_audit",
				RuleID: r.raw.ID,
				Action: "audit",
				Detail: matchedDetail,
			})
			if !finalVerdict.Matched {
				finalVerdict = DLPVerdict{
					Matched:  true,
					Action:   "audit",
					RuleID:   r.raw.ID,
					RuleName: r.raw.Name,
					Message:  r.raw.Message,
					Detail:   matchedDetail,
				}
			}
		}
	}

	if bodyRead && origBody != nil {
		req.Body = readCloserWrapper{
			Reader: io.MultiReader(bytes.NewReader(bodyBuf), origBody),
			Closer: origBody,
		}
		if bodyRedacted {
			delta := int64(len(bodyBuf) - origBodyLen)
			if req.ContentLength >= 0 {
				req.ContentLength += delta
				if req.ContentLength < 0 {
					req.ContentLength = 0
				}
				req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
			}
			req.GetBody = nil
		}
	}

	return finalVerdict, events
}

func shouldInspectRequestBody(req *http.Request) bool {
	if req == nil || req.Body == nil || req.Body == http.NoBody {
		return false
	}
	switch req.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	default:
		return req.ContentLength > 0
	}
}

func inspectHTTPResponse(rules []compiledDLPRule, req *http.Request, resp *http.Response) (DLPVerdict, []dlpMatchEvent) {
	if resp == nil || len(rules) == 0 {
		return DLPVerdict{}, nil
	}
	host := requestHost(req)
	respCT := resp.Header.Get("Content-Type")

	var candidates []*compiledDLPRule
	needBody := false
	for i := range rules {
		r := &rules[i]
		if !r.raw.Enabled || !r.matchesDirection("response") || !r.matchesHost(host) {
			continue
		}
		if !r.matchesContentType(respCT) {
			continue
		}
		candidates = append(candidates, r)
		if len(r.regexes) > 0 {
			needBody = true
		}
	}
	if len(candidates) == 0 {
		return DLPVerdict{}, nil
	}

	filenames := extractResponseFilenames(req, resp)
	var (
		origBody      io.ReadCloser
		rawBuf        []byte
		inspectBuf    []byte
		bodyRead      bool
		isGzipped     bool
		bodyRedacted  bool
		origRawLen    int
		finalVerdict  DLPVerdict
		events        []dlpMatchEvent
	)

	ce := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	canInspectBody := ce == "" || ce == "identity" || ce == "gzip"
	if needBody && canInspectBody && resp.Body != nil && resp.Body != http.NoBody {
		origBody = resp.Body
		var readErr error
		rawBuf, readErr = io.ReadAll(io.LimitReader(origBody, MaxDLPInspectBodyBytes))
		if readErr == nil {
			bodyRead = true
			origRawLen = len(rawBuf)
			if ce == "gzip" && len(rawBuf) > 0 {
				isGzipped = true
				if gz, err := gzip.NewReader(bytes.NewReader(rawBuf)); err == nil {
					if dec, err := io.ReadAll(io.LimitReader(gz, MaxDLPInspectBodyBytes)); err == nil {
						inspectBuf = dec
					}
					_ = gz.Close()
				}
			} else {
				inspectBuf = rawBuf
			}
		}
	}

	for _, r := range candidates {
		matchedDetail := ""

		// 1. Check blocked extensions (Content-Disposition filename or URL path).
		if matchedFile := r.matchBlockedExtension(filenames); matchedFile != "" {
			matchedDetail = fmt.Sprintf("blocked extension in response filename %q", matchedFile)
		}

		// 2. Check regex patterns against bounded response body.
		if matchedDetail == "" && len(r.regexes) > 0 && len(inspectBuf) > 0 {
			for _, re := range r.regexes {
				if re.Match(inspectBuf) {
					matchedDetail = fmt.Sprintf("matched pattern %q in response body", re.String())
					break
				}
			}
		}

		// 3. Content-Type-only rule (e.g. block executable downloads by MIME type).
		if matchedDetail == "" && len(r.blockedExts) == 0 && len(r.regexes) == 0 && len(r.contentTypes) > 0 {
			matchedDetail = fmt.Sprintf("matched response content-type %q", respCT)
		}

		if matchedDetail == "" {
			continue
		}

		switch r.action {
		case "block":
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_block",
				RuleID: r.raw.ID,
				Action: "block",
				Detail: matchedDetail,
			})
			if bodyRead && origBody != nil {
				resp.Body = readCloserWrapper{
					Reader: io.MultiReader(bytes.NewReader(rawBuf), origBody),
					Closer: origBody,
				}
			}
			return DLPVerdict{
				Matched:  true,
				Action:   "block",
				RuleID:   r.raw.ID,
				RuleName: r.raw.Name,
				Message:  r.raw.Message,
				Detail:   matchedDetail,
			}, events

		case "redact":
			// Only mutate uncompressed bodies in-place to avoid corrupting partial gzip streams.
			if !isGzipped && len(r.regexes) > 0 && len(inspectBuf) > 0 {
				nextBuf := inspectBuf
				for _, re := range r.regexes {
					nextBuf = re.ReplaceAll(nextBuf, []byte(dlpRedactionReplacement))
				}
				if !bytes.Equal(nextBuf, inspectBuf) {
					inspectBuf = nextBuf
					rawBuf = nextBuf
					bodyRedacted = true
				}
			}
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_redact",
				RuleID: r.raw.ID,
				Action: "redact",
				Detail: matchedDetail,
			})
			if !finalVerdict.Matched || finalVerdict.Action == "audit" {
				finalVerdict = DLPVerdict{
					Matched:  true,
					Action:   "redact",
					RuleID:   r.raw.ID,
					RuleName: r.raw.Name,
					Message:  r.raw.Message,
					Detail:   matchedDetail,
				}
			}

		default: // "audit"
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_audit",
				RuleID: r.raw.ID,
				Action: "audit",
				Detail: matchedDetail,
			})
			if !finalVerdict.Matched {
				finalVerdict = DLPVerdict{
					Matched:  true,
					Action:   "audit",
					RuleID:   r.raw.ID,
					RuleName: r.raw.Name,
					Message:  r.raw.Message,
					Detail:   matchedDetail,
				}
			}
		}
	}

	if bodyRead && origBody != nil {
		resp.Body = readCloserWrapper{
			Reader: io.MultiReader(bytes.NewReader(rawBuf), origBody),
			Closer: origBody,
		}
		if bodyRedacted {
			delta := int64(len(rawBuf) - origRawLen)
			if resp.ContentLength >= 0 {
				resp.ContentLength += delta
				if resp.ContentLength < 0 {
					resp.ContentLength = 0
				}
				resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
			}
		}
	}

	return finalVerdict, events
}

func inspectWSPayload(rules []compiledDLPRule, host, dir string, payload []byte) (WSVerdict, []dlpMatchEvent) {
	if len(rules) == 0 || len(payload) == 0 {
		return WSVerdict{}, nil
	}
	dlpDir := "ws_server"
	if dir == "client" || dir == "ws_client" {
		dlpDir = "ws_client"
	}

	curPayload := payload
	rewritten := false
	var events []dlpMatchEvent

	for i := range rules {
		r := &rules[i]
		if !r.raw.Enabled || !r.matchesDirection(dlpDir) || !r.matchesHost(host) {
			continue
		}
		if len(r.regexes) == 0 {
			continue
		}

		matchedPattern := ""
		for _, re := range r.regexes {
			if re.Match(curPayload) {
				matchedPattern = re.String()
				break
			}
		}
		if matchedPattern == "" {
			continue
		}

		detail := fmt.Sprintf("matched pattern %q in %s frame", matchedPattern, dlpDir)
		switch r.action {
		case "block":
			events = append(events, dlpMatchEvent{
				Kind:   "ws_block",
				RuleID: r.raw.ID,
				Action: "block",
				Detail: detail,
			})
			reason := strings.TrimSpace(r.raw.Message)
			if reason == "" {
				reason = "Blocked by LuxWig DLP policy"
				if r.raw.ID != "" {
					reason += " (" + r.raw.ID + ")"
				}
			}
			verdict := WSVerdict{
				Block:  true,
				Reason: reason,
			}
			if r.raw.SyntheticReply != "" {
				verdict.SyntheticReply = []byte(r.raw.SyntheticReply)
			}
			return verdict, events

		case "redact":
			next := curPayload
			for _, re := range r.regexes {
				next = re.ReplaceAll(next, []byte(dlpRedactionReplacement))
			}
			if !bytes.Equal(next, curPayload) {
				curPayload = next
				rewritten = true
			}
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_redact",
				RuleID: r.raw.ID,
				Action: "redact",
				Detail: detail,
			})

		default: // "audit"
			events = append(events, dlpMatchEvent{
				Kind:   "dlp_audit",
				RuleID: r.raw.ID,
				Action: "audit",
				Detail: detail,
			})
		}
	}

	if rewritten {
		return WSVerdict{RewrittenPayload: curPayload}, events
	}
	return WSVerdict{}, events
}

func extractRequestFilenames(req *http.Request, bodyPreview []byte) []string {
	var out []string
	if req != nil {
		if req.URL != nil && req.URL.Path != "" {
			if base := path.Base(req.URL.Path); base != "" && base != "/" && base != "." {
				out = append(out, base)
			}
		}
		if fn := extractDispositionFilename(req.Header.Get("Content-Disposition")); fn != "" {
			out = append(out, fn)
		}
	}
	if len(bodyPreview) > 0 && req != nil && strings.Contains(strings.ToLower(req.Header.Get("Content-Type")), "multipart/") {
		matches := multipartFilenameRE.FindAllSubmatch(bodyPreview, 32)
		for _, m := range matches {
			raw := string(m[1])
			if raw == "" && len(m) > 2 {
				raw = string(m[2])
			}
			raw = decodeRFC5987Value(strings.Trim(strings.TrimSpace(raw), `"`))
			if raw != "" {
				out = append(out, raw)
			}
		}
	}
	return out
}

func extractResponseFilenames(req *http.Request, resp *http.Response) []string {
	var out []string
	if resp != nil {
		if fn := extractDispositionFilename(resp.Header.Get("Content-Disposition")); fn != "" {
			out = append(out, fn)
		}
	}
	if req != nil && req.URL != nil && req.URL.Path != "" {
		if base := path.Base(req.URL.Path); base != "" && base != "/" && base != "." {
			out = append(out, base)
		}
	}
	return out
}

func extractDispositionFilename(cd string) string {
	cd = strings.TrimSpace(cd)
	if cd == "" {
		return ""
	}
	if _, params, err := mime.ParseMediaType(cd); err == nil {
		if fn := strings.TrimSpace(params["filename"]); fn != "" {
			return fn
		}
	}
	if m := multipartFilenameRE.FindStringSubmatch(cd); len(m) > 1 {
		raw := m[1]
		if raw == "" && len(m) > 2 {
			raw = m[2]
		}
		return decodeRFC5987Value(strings.Trim(strings.TrimSpace(raw), `"`))
	}
	return ""
}

func decodeRFC5987Value(v string) string {
	// Handles UTF-8''encoded%20name.exe style parameters.
	if idx := strings.Index(v, "''"); idx >= 0 {
		v = v[idx+2:]
	}
	if unesc, err := url.PathUnescape(v); err == nil {
		return unesc
	}
	return v
}

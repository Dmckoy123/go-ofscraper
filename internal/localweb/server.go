// Package localweb exposes a small loopback-only diagnostic interface.
package localweb

import (
	"bytes"
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"gofscraper/internal/auth"
	gohttp "gofscraper/internal/http"
)

//go:embed signing-rules.json
var bundledRules []byte

const meURL = "https://onlyfans.com/api2/v2/users/me"

// Server never accepts account credentials from the browser or forwards an
// arbitrary upstream URL. The local-only comparison accepts a recorded signature.
type Server struct {
	address         string
	credentials     *auth.Data
	rules           *auth.SignatureParams
	session         sessionClient
	inspectionProxy *url.URL
}

type sessionClient interface {
	Do(context.Context, *gohttp.Request) (*gohttp.Response, error)
	Close() error
}

// New loads credentials and optional signing rules from local files. An absent
// auth file is allowed so the status page can explain how to configure it.
func New(address, authPath, rulesPath string) (*Server, error) {
	var credentials *auth.Data
	data, err := auth.ReadAuthFile(authPath)
	if err == nil {
		if err = auth.Validate(data); err != nil {
			return nil, fmt.Errorf("invalid auth file: %w", err)
		}
		credentials = data
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read auth file: %w", err)
	}

	var rules *auth.SignatureParams
	if rulesPath == "" {
		rules, err = parseRules(bytes.NewReader(bundledRules))
	} else {
		rules, err = readRules(rulesPath)
	}
	if err != nil {
		return nil, fmt.Errorf("signing rules: %w", err)
	}
	if credentials != nil && credentials.AppToken == "" && rules.AppToken != "" {
		credentials.AppToken = rules.AppToken
	}
	return &Server{address: address, credentials: credentials, rules: rules, session: gohttp.New(credentials)}, nil
}

// readRules reads data from a local file. The server never downloads rules.
func readRules(path string) (*auth.SignatureParams, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open signing rules: %w", err)
	}
	defer f.Close()
	return parseRules(f)
}

func parseRules(r io.Reader) (*auth.SignatureParams, error) {
	data, err := io.ReadAll(io.LimitReader(r, 1024*1024+1))
	if err != nil || len(data) > 1024*1024 {
		return nil, fmt.Errorf("cannot read signing rules or file too large")
	}
	var raw struct {
		StaticParam      string   `json:"static_param"`
		Format           string   `json:"format"`
		ChecksumConstant *int     `json:"checksum_constant"`
		ChecksumIndexes  []int    `json:"checksum_indexes"`
		AppToken         string   `json:"app_token"`
		RemoveHeaders    []string `json:"remove_headers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("invalid signing rules JSON: %w", err)
	}
	if raw.ChecksumConstant == nil {
		return nil, fmt.Errorf("signing rules missing checksum_constant")
	}
	p := &auth.SignatureParams{StaticParam: raw.StaticParam, Format: raw.Format, ChecksumConstant: *raw.ChecksumConstant, ChecksumIndexes: raw.ChecksumIndexes, AppToken: raw.AppToken}
	if err := auth.ValidateSignatureParams(*p); err != nil {
		return nil, err
	}
	if len(p.AppToken) > 128 || strings.ContainsAny(p.AppToken, "\r\n") {
		return nil, fmt.Errorf("invalid rules app_token")
	}
	for _, h := range raw.RemoveHeaders {
		switch strings.ToLower(h) {
		case "user_id", "user-id":
			p.RemoveUserID = true
		default:
			return nil, fmt.Errorf("unsupported remove_headers entry")
		}
	}
	return p, nil
}

// Listen binds only to IPv4 loopback, including when port zero is requested.
func Listen(port string, authPath, rulesPath, inspectionProxy string) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		return err
	}
	defer listener.Close()
	s, err := New(listener.Addr().String(), authPath, rulesPath)
	if err != nil {
		return err
	}
	if inspectionProxy != "" {
		proxyURL, err := gohttp.LocalProxyURL(inspectionProxy)
		if err != nil {
			return err
		}
		proxied, err := gohttp.NewWithLocalProxy(s.credentials, inspectionProxy)
		if err != nil {
			return err
		}
		_ = s.session.Close()
		s.session = proxied
		s.inspectionProxy = proxyURL
		fmt.Println("WARNING: Local inspection proxy can read and modify requests, credentials, and responses.")
	}
	defer s.session.Close()
	fmt.Printf("Local diagnostics: http://%s/\n", listener.Addr())
	server := &http.Server{Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
	return server.Serve(listener)
}

// Handler rejects DNS-rebinding hostnames and cross-origin requests. Browser
// actions are POST-only and require an exact same-origin Origin header.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.index)
	mux.HandleFunc("/app.js", s.script)
	mux.HandleFunc("/api/status", s.status)
	mux.HandleFunc("/api/check", s.check)
	mux.HandleFunc("/api/chat", s.chat)
	mux.HandleFunc("/api/chat-unpaid-test", s.chat)
	mux.HandleFunc("/api/compare-signature", s.compareSignature)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; img-src 'self' https://cdn2.onlyfans.com; media-src 'self' https://cdn2.onlyfans.com; style-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		if r.Host != s.address {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+s.address {
			http.Error(w, "invalid origin", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, indexHTML)
}
func (s *Server) script(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	_, _ = io.WriteString(w, appJS)
}
func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	result := map[string]any{"auth_loaded": s.credentials != nil, "rules_loaded": s.rules != nil}
	if s.credentials != nil {
		result["auth_id_matches"] = authIDMatches(s.credentials)
		result["x_hash_loaded"] = s.credentials.XHash != ""
		result["x_of_rev_loaded"] = s.credentials.XOfRev != ""
	}
	writeJSON(w, http.StatusOK, result)
}
func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Origin") != "http://"+s.address || r.Header.Get("X-Local-Request") != "1" {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	if s.credentials == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "No auth file was loaded; configure it and restart."})
		return
	}
	req := gohttp.NewRequest(meURL)
	// Match the ordinary web API's non-secret request headers. Authentication
	// headers are applied separately by the origin-scoped session client.
	req.Headers["accept"] = "application/json, text/plain, */*"
	req.Headers["origin"] = "https://onlyfans.com"
	req.Headers["referer"] = "https://onlyfans.com/"
	if s.rules != nil {
		req.Headers["user-id"] = s.credentials.UserID
		if err := auth.CreateSign(meURL, req.Headers, *s.rules); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Unable to sign request; check local signing rules."})
			return
		}
		// Keep user-id on this authenticated diagnostic request. Some rule
		// snapshots suggest removing it, but Firefox can send the header on
		// successful signed requests. Whether this endpoint accepts it is
		// not yet verified against the live service.
	}
	resp, err := s.session.Do(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "OnlyFans request failed; check network connectivity."})
		return
	}
	defer resp.Close()
	if !resp.IsOK() {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("OnlyFans returned HTTP %d. Diagnostic: %s", resp.StatusCode, summarizeUpstreamError(resp))})
		return
	}
	var profile struct {
		ID       json.Number `json:"id"`
		Name     string      `json:"name"`
		Username string      `json:"username"`
	}
	decoder := json.NewDecoder(io.LimitReader(resp.Body, 1024*1024))
	decoder.UseNumber()
	if err := decoder.Decode(&profile); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "OnlyFans returned an invalid profile response."})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": string(profile.ID), "name": profile.Name, "username": profile.Username})
}

// compareSignature is local-only and performs no network requests. URL, time,
// and signature are consumed in memory, never logged or echoed. The URL is
// accepted only as signer input; it is never passed to the session client.
func (s *Server) compareSignature(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Origin") != "http://"+s.address || r.Header.Get("X-Local-Request") != "1" {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	if s.credentials == nil || s.rules == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Load an auth file and signing rules first."})
		return
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 8193))
	if err != nil || len(data) > 8192 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid comparison input."})
		return
	}
	var input struct {
		URL  string `json:"url"`
		Time string `json:"time"`
		Sign string `json:"sign"`
	}
	if json.Unmarshal(data, &input) != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid comparison input."})
		return
	}
	input.URL = strings.TrimSpace(input.URL)
	input.Time = strings.TrimSpace(input.Time)
	input.Sign = strings.TrimSpace(input.Sign)
	u, err := url.Parse(input.URL)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, "onlyfans.com") || u.User != nil || u.Opaque != "" || u.Fragment != "" || u.ForceQuery || !strings.HasPrefix(u.Path, "/api2/v2/") || len(input.URL) > 4096 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Use the exact HTTPS OnlyFans API request URL from Firefox."})
		return
	}
	timestamp, err := strconv.ParseInt(input.Time, 10, 64)
	if err != nil || timestamp <= 0 || len(input.Time) != 13 || input.Time[0] == '0' || strconv.FormatInt(timestamp, 10) != input.Time || len(input.Sign) == 0 || len(input.Sign) > 1024 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Use the time and sign values from the same Firefox request."})
		return
	}
	headers := map[string]string{"user-id": s.credentials.UserID}
	if err := auth.CreateSignAt(input.URL, headers, *s.rules, timestamp); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Could not calculate a local signature."})
		return
	}
	matches := subtle.ConstantTimeCompare([]byte(headers["sign"]), []byte(input.Sign)) == 1
	detail := "match"
	if !matches {
		detail = signatureMismatchCategory(headers["sign"], input.Sign)
		// Some requests are made before a logged-in account is loaded. This
		// alternate calculation is diagnostic only; it never changes a live
		// request or exposes the account ID or either signature.
		guest := map[string]string{"user-id": "0"}
		if s.credentials.UserID != "0" && auth.CreateSignAt(input.URL, guest, *s.rules, timestamp) == nil && subtle.ConstantTimeCompare([]byte(guest["sign"]), []byte(input.Sign)) == 1 {
			detail = "guest_match"
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"matches": matches, "detail": detail})
}

// signatureMismatchCategory emits only a fixed label, never signature parts.
// It identifies which stage differs without revealing either signature.
func signatureMismatchCategory(expected, actual string) string {
	want, got := strings.Split(expected, ":"), strings.Split(actual, ":")
	if len(want) != 4 || len(got) != 4 {
		return "unrecognized_format"
	}
	if subtle.ConstantTimeCompare([]byte(want[0]), []byte(got[0])) != 1 || subtle.ConstantTimeCompare([]byte(want[3]), []byte(got[3])) != 1 {
		return "format_differs"
	}
	if subtle.ConstantTimeCompare([]byte(want[1]), []byte(got[1])) != 1 {
		return "hash_differs"
	}
	if subtle.ConstantTimeCompare([]byte(want[2]), []byte(got[2])) != 1 {
		return "checksum_differs"
	}
	return "unrecognized_format"
}

// authIDMatches returns nil when no unambiguous auth_id cookie is available.
// It exposes only a boolean, never a cookie or account identifier.
func authIDMatches(credentials *auth.Data) *bool {
	cookies, err := http.ParseCookie(auth.MakeCookies(credentials))
	if err != nil {
		return nil
	}
	var id string
	count := 0
	for _, cookie := range cookies {
		if cookie.Name == "auth_id" {
			id = cookie.Value
			count++
		}
	}
	if count != 1 || id == "" {
		return nil
	}
	matches := id == credentials.UserID
	return &matches
}

// summarizeUpstreamError returns only fixed phrases. Never return the response
// body, upstream headers, unknown messages, or dynamic upstream error codes:
// any of them could include session data or account identifiers.
func summarizeUpstreamError(resp *gohttp.Response) string {
	if strings.EqualFold(strings.TrimSpace(resp.Headers.Get("Cf-Mitigated")), "challenge") {
		return "upstream indicated a security challenge; cause not confirmed."
	}
	mediaType, _, _ := mime.ParseMediaType(resp.Headers.Get("Content-Type"))
	if resp.Body == nil {
		return "no response body available; cause unknown."
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024+1))
	if err != nil || len(body) > 64*1024 {
		return "response unavailable or too large; cause unknown."
	}
	if json.Valid(body) {
		var envelope struct {
			Message string          `json:"message"`
			Code    json.RawMessage `json:"code"`
			Error   json.RawMessage `json:"error"`
		}
		_ = json.Unmarshal(body, &envelope)
		var nested struct {
			Message string          `json:"message"`
			Code    json.RawMessage `json:"code"`
		}
		_ = json.Unmarshal(envelope.Error, &nested)
		var errorText string
		_ = json.Unmarshal(envelope.Error, &errorText)
		for _, msg := range []string{envelope.Message, nested.Message, errorText} {
			if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(msg), "."), "please refresh the page") {
				return "upstream requested a page refresh; signing or session state may be involved."
			}
		}
		if resp.StatusCode == http.StatusBadRequest {
			for _, code := range []json.RawMessage{envelope.Code, nested.Code} {
				switch string(bytes.TrimSpace(code)) {
				case `117`, `"117"`:
					return "service error 117; account verification may be required. Check your account in Firefox."
				case `301`, `"301"`:
					return "service error 301; the account ID may not match the session."
				case `401`, `"401"`:
					return "service error 401; signing or authentication may be rejected."
				}
			}
		}
		return "JSON error response; cause not identified."
	}
	if strings.EqualFold(mediaType, "text/html") {
		return "HTML error response; cause not identified."
	}
	if len(body) == 0 {
		return "empty response; cause not identified."
	}
	return "non-JSON error response; cause not identified."
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

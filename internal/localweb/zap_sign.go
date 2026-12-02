package localweb

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	"gofscraper/internal/auth"
)

// SignZAP signs one GET request offline. The exact targets must be explicitly
// listed by the operator; it never performs a network request.
func SignZAP(authPath, rulesPath, allowPath string, input io.Reader, output io.Writer) error {
	data, err := auth.ReadAuthFile(authPath)
	if err != nil {
		return fmt.Errorf("cannot read auth file")
	}
	if err := auth.Validate(data); err != nil {
		return fmt.Errorf("invalid auth file")
	}
	var rules *auth.SignatureParams
	if rulesPath == "" {
		rules, err = parseRules(strings.NewReader(string(bundledRules)))
	} else {
		rules, err = readRules(rulesPath)
	}
	if err != nil {
		return fmt.Errorf("invalid signing rules")
	}
	file, err := os.Open(allowPath)
	if err != nil {
		return fmt.Errorf("cannot read allowlist")
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(raw) > 65536 {
		return fmt.Errorf("invalid allowlist")
	}
	var allow struct {
		URLs []string `json:"urls"`
	}
	if err := json.Unmarshal(raw, &allow); err != nil || len(allow.URLs) == 0 || len(allow.URLs) > 100 {
		return fmt.Errorf("invalid allowlist")
	}
	for _, target := range allow.URLs {
		if !validZAPTarget(target) {
			return fmt.Errorf("invalid allowlisted target")
		}
	}
	reqBytes, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(reqBytes) > 8192 {
		return fmt.Errorf("invalid signing request")
	}
	var req struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	}
	if err := json.Unmarshal(reqBytes, &req); err != nil || req.Method != "GET" || !validZAPTarget(req.URL) {
		return fmt.Errorf("target not permitted")
	}
	found := false
	for _, target := range allow.URLs {
		if target == req.URL {
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("target not in allowlist")
	}
	headers := map[string]string{"user-id": data.UserID}
	if err := auth.CreateSign(req.URL, headers, *rules); err != nil {
		return fmt.Errorf("signing failed")
	}
	return json.NewEncoder(output).Encode(map[string]string{"sign": headers["sign"], "time": headers["time"], "user-id": data.UserID})
}

// Limit this template to exact HTTPS chat-message routes. Query strings must
// also match the allowlist byte-for-byte, including ordering and encoding.
func validZAPTarget(raw string) bool {
	if len(raw) > 4096 {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != "onlyfans.com" || u.User != nil || u.Fragment != "" || u.Opaque != "" || u.ForceQuery || u.RawPath != "" {
		return false
	}
	const prefix, suffix = "/api2/v2/chats/", "/messages"
	if !strings.HasPrefix(u.Path, prefix) || !strings.HasSuffix(u.Path, suffix) {
		return false
	}
	return numericID(strings.TrimSuffix(strings.TrimPrefix(u.Path, prefix), suffix))
}

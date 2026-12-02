package localweb

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gofscraper/internal/auth"
)

func TestSignZAPOfflineAndExactAllowlist(t *testing.T) {
	dir := t.TempDir()
	authPath := filepath.Join(dir, "auth.json")
	allowPath := filepath.Join(dir, "allow.json")
	const target = "https://onlyfans.com/api2/v2/chats/42/messages?limit=50&order=desc"
	authData := `{"auth_cookie":"testsecret","auth_user_agent":"test","auth_x_bc":"private","auth_user_id":"123"}`
	if err := os.WriteFile(authPath, []byte(authData), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowPath, []byte(`{"urls":["`+target+`"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := SignZAP(authPath, "", allowPath, strings.NewReader(`{"method":"GET","url":"`+target+`"}`), &out); err != nil {
		t.Fatal(err)
	}
	var result map[string]string
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	rules, err := parseRules(strings.NewReader(string(bundledRules)))
	if err != nil {
		t.Fatal(err)
	}
	tm := result["time"]
	var timestamp int64
	if _, err := fmt.Sscan(tm, &timestamp); err != nil {
		t.Fatal(err)
	}
	expected := map[string]string{"user-id": "123"}
	if err := auth.CreateSignAt(target, expected, *rules, timestamp); err != nil || expected["sign"] != result["sign"] || result["user-id"] != "123" {
		t.Fatal("signature mismatch")
	}
	if strings.Contains(out.String(), "testsecret") || strings.Contains(out.String(), "private") {
		t.Fatal("secret leaked")
	}
	for _, req := range []string{
		`{"method":"POST","url":"` + target + `"}`,
		`{"method":"GET","url":"https://onlyfans.com/api2/v2/chats/43/messages?limit=50&order=desc"}`,
		`{"method":"GET","url":"https://onlyfans.com/api2/v2/chats/42/messages?order=desc&limit=50"}`,
		`{"method":"GET","url":"https://onlyfans.com.evil.test/api2/v2/chats/42/messages"}`,
		`{"method":"GET","url":"https://onlyfans.com/api2/v2/users/me"}`,
	} {
		out.Reset()
		if err := SignZAP(authPath, "", allowPath, strings.NewReader(req), &out); err == nil || out.Len() != 0 {
			t.Fatal("unapproved request signed")
		}
	}
}
func TestZAPTargetValidation(t *testing.T) {
	for _, bad := range []string{"https://onlyfans.com:443/api2/v2/chats/42/messages", "https://onlyfans.com/api2/v2/chats/42/messages#foo", "https://onlyfans.com/api2/v2/chats/42/messages/", "https://onlyfans.com/api2/v2/chats/../messages", "https://onlyfans.com/api2/v2/chats/42%2Fmessages", "https://onlyfans.com/api2/v2/chats/42/messages?"} {
		if validZAPTarget(bad) {
			t.Errorf("unexpected target: %s", bad)
		}
	}
}

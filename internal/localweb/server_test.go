package localweb

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gofscraper/internal/auth"
	gohttp "gofscraper/internal/http"
)

func TestLocalHostAndOriginProtection(t *testing.T) {
	s, err := New("127.0.0.1:8080", filepath.Join(t.TempDir(), "missing.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		method, path, host, origin, marker string
		status                             int
	}{
		{"GET", "/", "127.0.0.1:8080", "", "", 200},
		{"GET", "/", "evil.example:8080", "", "", 403},
		{"GET", "/api/status", "127.0.0.1:8080", "https://evil.example", "", 403},
		{"POST", "/api/check", "127.0.0.1:8080", "", "1", 403},
		{"POST", "/api/check", "127.0.0.1:8080", "http://127.0.0.1:8080", "", 403},
		{"POST", "/api/check", "127.0.0.1:8080", "http://127.0.0.1:8080", "1", 409},
		{"GET", "/api/check", "127.0.0.1:8080", "", "", 405},
	}
	for _, tc := range tests {
		req := httptest.NewRequest(tc.method, "http://"+tc.host+tc.path, nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.marker != "" {
			req.Header.Set("X-Local-Request", tc.marker)
		}
		rr := httptest.NewRecorder()
		s.Handler().ServeHTTP(rr, req)
		if rr.Code != tc.status {
			t.Errorf("%s %s host=%s origin=%s: got %d want %d", tc.method, tc.path, tc.host, tc.origin, rr.Code, tc.status)
		}
		if rr.Header().Get("Cache-Control") != "no-store" {
			t.Error("missing cache control")
		}
	}
}

func TestRulesValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	for _, tc := range []struct {
		body  string
		valid bool
	}{
		{`{"static_param":"x","format":"%s:%d","checksum_constant":0,"checksum_indexes":[0,39]}`, true},
		{`{"static_param":"x","format":"%s:%d","checksum_constant":0,"checksum_indexes":[-1]}`, false},
		{`{"static_param":"x","format":"%s:%d","checksum_constant":0,"checksum_indexes":[40]}`, false},
		{`{}`, false},
	} {
		if err := os.WriteFile(path, []byte(tc.body), 0600); err != nil {
			t.Fatal(err)
		}
		_, err := readRules(path)
		if (err == nil) != tc.valid {
			t.Errorf("rules %s: error %v", tc.body, err)
		}
	}
}

func TestNoAuthSecretsInStatus(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, []byte(`{"auth_cookie":"supersecret","auth_x_bc":"othertoken","auth_user_agent":"test","auth_user_id":"1"}`), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := New("127.0.0.1:8080", path, "")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/status", nil)
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if strings.Contains(rr.Body.String(), "supersecret") || strings.Contains(rr.Body.String(), "othertoken") {
		t.Fatal("status exposed credentials")
	}
}

// The browser cannot select an upstream or receive auth values in the result.
type fakeSession struct {
	requested string
	headers   map[string]string
	status    int
}

func (f *fakeSession) Do(_ context.Context, req *gohttp.Request) (*gohttp.Response, error) {
	f.requested = req.URL
	f.headers = req.Headers
	return &gohttp.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader(`{"id":123,"name":"Test","username":"test","private":"not returned"}`))}, nil
}
func (f *fakeSession) Close() error { return nil }

func TestCheckUsesFixedUpstreamAndReturnsLimitedProfile(t *testing.T) {
	fake := &fakeSession{status: 200}
	s := &Server{address: "127.0.0.1:8080", credentials: &auth.Data{Cookie: "secret", UserID: "123"}, session: fake}
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/check?url=https://evil.example", nil)
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("X-Local-Request", "1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 || fake.requested != meURL {
		t.Fatalf("status=%d url=%s response=%s", rr.Code, fake.requested, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "secret") || strings.Contains(rr.Body.String(), "private") {
		t.Fatal("sensitive value leaked")
	}
	if !strings.Contains(rr.Body.String(), `"username":"test"`) {
		t.Fatal("missing profile")
	}
}

func TestBundledRulesAndSigning(t *testing.T) {
	s, err := New("127.0.0.1:8080", filepath.Join(t.TempDir(), "missing.json"), "")
	if err != nil {
		t.Fatal(err)
	}
	if s.rules == nil || !s.rules.RemoveUserID {
		t.Fatal("bundled rules not loaded")
	}
	fake := &fakeSession{status: 200}
	s.credentials = &auth.Data{Cookie: "secret", UserID: "123"}
	s.session = fake
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/check", nil)
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("X-Local-Request", "1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 || !strings.HasPrefix(fake.headers["sign"], "68816:") || fake.headers["time"] == "" {
		t.Fatalf("check/signing failed: %d", rr.Code)
	}
}

func TestRulesRejectUnsupportedRemoveHeaders(t *testing.T) {
	_, err := parseRules(strings.NewReader(`{"static_param":"x","format":"{}:{:x}","checksum_constant":0,"checksum_indexes":[1],"remove_headers":["cookie"]}`))
	if err == nil {
		t.Fatal("accepted unknown header removal")
	}
}

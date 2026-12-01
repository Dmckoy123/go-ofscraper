package localweb

import (
	"net/http/httptest"
	"strings"
	"testing"

	"gofscraper/internal/auth"
)

func TestExpoOriginValidation(t *testing.T) {
	for _, tc := range []struct {
		origin string
		valid  bool
	}{
		{"", true}, {"https://example.expo.dev", true}, {"https://example.expo.dev:443", true},
		{"http://example.expo.dev", false}, {"https://*.expo.dev", false}, {"null", false},
		{"https://example.expo.dev/path", false}, {"https://example.expo.dev?x=1", false},
		{"https://a@expo.dev", false},
	} {
		if got := validateOrigin(tc.origin) == nil; got != tc.valid {
			t.Errorf("origin %q valid %v", tc.origin, got)
		}
	}
}

func TestExpoAPIAccessControls(t *testing.T) {
	const address = "192.168.1.4:8443"
	const origin = "https://preview.example"
	fake := &fakeSession{status: 200}
	s := &Server{address: address, credentials: &auth.Data{Cookie: "hidden", UserID: "123"}, session: fake}
	handler := s.expoHandler("secret-token", origin)
	tests := []struct {
		method, path, host, origin, auth string
		expected                         int
		cors                             bool
	}{
		{"GET", "/api/status", address, origin, "Bearer secret-token", 200, true},
		{"GET", "/api/status", address, "", "Bearer secret-token", 200, false},
		{"GET", "/api/status", address, origin, "", 401, true},
		{"GET", "/api/status", address, origin, "Bearer wrong", 401, true},
		{"GET", "/api/status", address, "https://evil.example", "Bearer secret-token", 403, false},
		{"GET", "/api/status", "evil.example:8443", origin, "Bearer secret-token", 403, false},
		{"OPTIONS", "/api/check", address, origin, "", 204, true},
		{"OPTIONS", "/api/check", address, "", "", 403, false},
		{"POST", "/api/check", address, origin, "Bearer secret-token", 200, true},
		{"GET", "/api/check", address, origin, "Bearer secret-token", 405, true},
		{"GET", "/", address, origin, "Bearer secret-token", 404, true},
		{"OPTIONS", "/unrelated", address, origin, "", 403, true},
	}
	for _, tc := range tests {
		req := httptest.NewRequest(tc.method, "https://"+tc.host+tc.path, nil)
		if tc.origin != "" {
			req.Header.Set("Origin", tc.origin)
		}
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		if rr.Code != tc.expected {
			t.Errorf("%s %s host %s origin %s: got %d want %d", tc.method, tc.path, tc.host, tc.origin, rr.Code, tc.expected)
		}
		if (rr.Header().Get("Access-Control-Allow-Origin") == origin) != tc.cors {
			t.Errorf("unexpected CORS on %s %s", tc.method, tc.path)
		}
		if strings.Contains(rr.Body.String(), "secret-token") || strings.Contains(rr.Body.String(), "hidden") {
			t.Error("token or auth leaked")
		}
	}
	if fake.requested != meURL {
		t.Errorf("incorrect upstream %q", fake.requested)
	}
}

func TestExpoPreflightPrivateNetwork(t *testing.T) {
	s := &Server{address: "127.0.0.1:8443"}
	req := httptest.NewRequest("OPTIONS", "https://127.0.0.1:8443/api/status", nil)
	req.Header.Set("Origin", "https://preview.example")
	req.Header.Set("Access-Control-Request-Private-Network", "true")
	rr := httptest.NewRecorder()
	s.expoHandler("secret", "https://preview.example").ServeHTTP(rr, req)
	if rr.Code != 204 || rr.Header().Get("Access-Control-Allow-Private-Network") != "true" {
		t.Fatalf("preflight failed: %d %v", rr.Code, rr.Header())
	}
}

func TestValidExpoHost(t *testing.T) {
	for _, tc := range []struct {
		host  string
		valid bool
	}{
		{"192.168.1.5", true}, {"127.0.0.1", true}, {"local.example.com", true},
		{"https://local.example.com", false}, {"local.example.com:443", false}, {"bad..example", false},
		{"-bad.example", false}, {"8.8.8.8", false},
	} {
		if got := validExpoHost(tc.host); got != tc.valid {
			t.Errorf("%q valid %v", tc.host, got)
		}
	}
}

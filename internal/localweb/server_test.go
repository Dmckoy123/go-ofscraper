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
	if fake.headers["accept"] != "application/json, text/plain, */*" || fake.headers["origin"] != "https://onlyfans.com" || fake.headers["referer"] != "https://onlyfans.com/" {
		t.Error("missing fixed web API headers")
	}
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

func TestUpstreamErrorSummaryDoesNotLeak(t *testing.T) {
	tests := []struct{ body, contentType, challenge, want string }{
		{`{"error":{"message":"Please refresh the page","secret":"sess=supersecret"}}`, "application/json", "", "upstream requested a page refresh; signing or session state may be involved."},
		{`{"message":"Please refresh the page."}`, "application/json", "", "upstream requested a page refresh; signing or session state may be involved."},
		{`{"error":"Please refresh the page"}`, "application/json", "", "upstream requested a page refresh; signing or session state may be involved."},
		{`{"error":{"message":"supersecret"},"code":123456}`, "application/json", "", "JSON error response; cause not identified."},
		{`{"error":{"code":117,"message":"supersecret"}}`, "application/json", "", "service error 117; account verification may be required. Check your account in Firefox."},
		{`{"error":{"code":"301","message":"supersecret"}}`, "application/json", "", "service error 301; the account ID may not match the session."},
		{`{"error":{"code":401}}`, "application/json", "", "service error 401; signing or authentication may be rejected."},
		{`<html>supersecret</html>`, "text/html; charset=utf-8", "", "HTML error response; cause not identified."},
		{`supersecret`, "text/plain", "challenge", "upstream indicated a security challenge; cause not confirmed."},
		{strings.Repeat("a", 65537), "text/plain", "", "response unavailable or too large; cause unknown."},
		{``, "", "", "empty response; cause not identified."},
		{`supersecret`, "text/plain", "", "non-JSON error response; cause not identified."},
	}
	for _, tc := range tests {
		resp := &gohttp.Response{StatusCode: 400, Headers: http.Header{"Content-Type": []string{tc.contentType}, "Cf-Mitigated": []string{tc.challenge}}, Body: io.NopCloser(strings.NewReader(tc.body))}
		got := summarizeUpstreamError(resp)
		if got != tc.want || strings.Contains(got, "supersecret") {
			t.Errorf("got %q want %q", got, tc.want)
		}
	}
}

type errorSession struct{}

func (errorSession) Do(_ context.Context, _ *gohttp.Request) (*gohttp.Response, error) {
	return &gohttp.Response{StatusCode: 400, Headers: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"error":{"message":"Please refresh the page", "cookie":"supersecret"}}`))}, nil
}
func (errorSession) Close() error { return nil }

func TestCheckSanitizesUpstreamError(t *testing.T) {
	s := &Server{address: "127.0.0.1:8080", credentials: &auth.Data{Cookie: "supersecret", UserID: "123"}, session: errorSession{}}
	req := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/check", nil)
	req.Header.Set("Origin", "http://127.0.0.1:8080")
	req.Header.Set("X-Local-Request", "1")
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, req)
	if rr.Code != 502 || !strings.Contains(rr.Body.String(), "upstream requested a page refresh") || strings.Contains(rr.Body.String(), "supersecret") {
		t.Fatalf("unexpected response: %d %s", rr.Code, rr.Body.String())
	}
}

func TestAuthIDComparison(t *testing.T) {
	for _, tc := range []struct {
		cookie, userID string
		want           *bool
	}{
		{"sess=secret; auth_id=123", "123", boolPtr(true)},
		{"auth_id=123; sess=secret", "456", boolPtr(false)},
		{"secret", "123", nil},
		{"sess=secret; auth_id=123; auth_id=456", "123", nil},
		{"sess=secret; auth_id=; auth_id=123", "123", nil},
	} {
		got := authIDMatches(&auth.Data{Cookie: tc.cookie, UserID: tc.userID})
		if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
			t.Fatal("incorrect comparison result")
		}
	}
}
func boolPtr(b bool) *bool { return &b }

func TestStatusOnlyReportsIDMatchBoolean(t *testing.T) {
	s := &Server{address: "127.0.0.1:8080", credentials: &auth.Data{Cookie: "auth_id=123456789; sess=supersecret", UserID: "123456789"}}
	rr := httptest.NewRecorder()
	s.Handler().ServeHTTP(rr, httptest.NewRequest("GET", "http://127.0.0.1:8080/api/status", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"auth_id_matches":true`) || strings.Contains(rr.Body.String(), "123456789") || strings.Contains(rr.Body.String(), "supersecret") {
		t.Fatal("status leaked identity or failed")
	}
}

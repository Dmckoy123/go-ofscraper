package http

import (
	"context"
	"io"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gofscraper/internal/auth"
)

type roundTripFunc func(*stdhttp.Request) (*stdhttp.Response, error)

func (f roundTripFunc) RoundTrip(r *stdhttp.Request) (*stdhttp.Response, error) { return f(r) }

func TestAuthOrigin(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"https://onlyfans.com/api2/v2/users/me", true},
		{"https://ONLYFANS.COM:443/x", true},
		{"http://onlyfans.com/x", false},
		{"https://onlyfans.com:8443/x", false},
		{"https://onlyfans.com.evil.example/x", false},
		{"https://media.onlyfans.com/x", false},
		{"https://onlyfans.com@evil.example/x", false},
	} {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := isAuthOrigin(u); got != tc.want {
			t.Errorf("isAuthOrigin(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestSessionScopesCredentialsAndDoesNotMutateRequest(t *testing.T) {
	session := New(&auth.Data{Cookie: "secret-cookie", XBC: "secret-xbc", UserID: "42", UserAgent: "test", XHash: "secret-xhash", XOfRev: "fake-revision"})
	session.rateLimit.enabled = false
	var captured stdhttp.Header
	session.client.Transport = roundTripFunc(func(r *stdhttp.Request) (*stdhttp.Response, error) {
		captured = r.Header.Clone()
		return &stdhttp.Response{StatusCode: 200, Header: make(stdhttp.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
	for _, tc := range []struct {
		u             string
		authenticated bool
	}{
		{"https://onlyfans.com/api2/v2/users/me", true},
		{"https://example.org/media", false},
		{"http://onlyfans.com/x", false},
	} {
		req := NewRequest(tc.u)
		resp, err := session.Do(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Close()
		if got := captured.Get("Cookie"); (got != "") != tc.authenticated {
			t.Errorf("%s cookie = %q", tc.u, got)
		}
		if got := captured.Get("X-Bc"); (got != "") != tc.authenticated {
			t.Errorf("%s x-bc = %q", tc.u, got)
		}
		if got := captured.Get("User-Id"); (got != "") != tc.authenticated {
			t.Errorf("%s user ID was not scoped correctly", tc.u)
		}
		if got := captured.Get("X-Hash"); (got != "") != tc.authenticated || (tc.authenticated && got != "secret-xhash") {
			t.Errorf("%s x-hash was not scoped correctly", tc.u)
		}
		if got := captured.Get("X-Of-Rev"); (got != "") != tc.authenticated || (tc.authenticated && got != "fake-revision") {
			t.Errorf("%s x-of-rev was not scoped correctly", tc.u)
		}
		if len(req.Headers) != 0 {
			t.Errorf("request headers were mutated: %v", req.Headers)
		}
	}
}

func TestAuthenticatedRedirectNotFollowed(t *testing.T) {
	session := New(&auth.Data{Cookie: "secret", UserID: "42", XBC: "test", UserAgent: "test"})
	session.rateLimit.enabled = false
	calls := 0
	session.client.Transport = roundTripFunc(func(r *stdhttp.Request) (*stdhttp.Response, error) {
		calls++
		return &stdhttp.Response{StatusCode: 302, Header: stdhttp.Header{"Location": []string{"https://other.example/"}}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	})
	resp, err := session.Do(context.Background(), NewRequest("https://onlyfans.com/a"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Close()
	if resp.StatusCode != 302 || calls != 1 {
		t.Fatalf("status %d, requests %d", resp.StatusCode, calls)
	}
}

func TestOmitUserIDAfterAuthInjection(t *testing.T) {
	session := New(&auth.Data{Cookie: "secret", UserID: "42", XBC: "test", UserAgent: "test"})
	session.rateLimit.enabled = false
	session.client.Transport = roundTripFunc(func(r *stdhttp.Request) (*stdhttp.Response, error) {
		if r.Header.Get("user-id") != "" || r.Header.Get("Cookie") == "" {
			t.Error("header removal or auth injection failed")
		}
		return &stdhttp.Response{StatusCode: 200, Header: make(stdhttp.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
	req := NewRequest("https://onlyfans.com/api2/v2/users/me")
	req.OmitUserID = true
	req.Headers["user-id"] = "42"
	resp, err := session.Do(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Close()
}

func TestFullCookieHeaderScopedToOnlyFans(t *testing.T) {
	session := New(&auth.Data{Cookie: "auth_id=42; sess=secret; extra=test", UserID: "42", XBC: "x", UserAgent: "test"})
	session.rateLimit.enabled = false
	session.client.Transport = roundTripFunc(func(r *stdhttp.Request) (*stdhttp.Response, error) {
		want := ""
		if r.URL.Host == "onlyfans.com" {
			want = "auth_id=42; sess=secret; extra=test"
		}
		if r.Header.Get("Cookie") != want {
			t.Error("cookie header incorrectly constructed or scoped")
		}
		return &stdhttp.Response{StatusCode: 200, Header: make(stdhttp.Header), Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
	})
	for _, u := range []string{"https://onlyfans.com/api2/v2/users/me", "https://other.example/"} {
		resp, err := session.Do(context.Background(), NewRequest(u))
		if err != nil {
			t.Fatal(err)
		}
		resp.Close()
	}
}

func TestLocalInspectionProxyValidation(t *testing.T) {
	for _, tc := range []struct {
		raw string
		ok  bool
	}{
		{"http://127.0.0.1:8090", true},
		{"http://127.0.0.1:0", false},
		{"http://127.0.0.1:65536", false},
		{"https://127.0.0.1:8090", false},
		{"http://127.0.0.1", false},
		{"http://localhost:8090", false},
		{"http://192.168.1.3:8090", false},
		{"http://127.0.0.1:8090/path", false},
		{"http://u:p@127.0.0.1:8090", false},
		{"http://127.0.0.1:8090?x=1", false},
	} {
		s, err := NewWithLocalProxy(nil, tc.raw)
		if (err == nil) != tc.ok {
			t.Errorf("%q accepted=%v", tc.raw, err == nil)
		}
		if s != nil {
			s.Close()
		}
	}
}

func TestLocalInspectionProxyRoutesWithoutCredentialsToOtherOrigin(t *testing.T) {
	calls := 0
	proxy := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		calls++
		if r.URL.String() != "http://test.invalid/example" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Bc") != "" {
			t.Error("unexpected target or credentials")
		}
		w.WriteHeader(stdhttp.StatusOK)
		_, _ = io.WriteString(w, "fake")
	}))
	defer proxy.Close()
	s, err := NewWithLocalProxy(&auth.Data{Cookie: "secret", XBC: "secret"}, proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.rateLimit.enabled = false
	resp, err := s.Do(context.Background(), NewRequest("http://test.invalid/example"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Close()
	if calls != 1 {
		t.Fatalf("proxy calls = %d", calls)
	}
}

func TestDefaultSessionDoesNotUseEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8090")
	s := New(nil)
	defer s.Close()
	if s.client.Transport.(*stdhttp.Transport).Proxy != nil {
		t.Fatal("environment proxy unexpectedly enabled")
	}
}

func TestLocalInspectionProxyHTTPSConnectAndFailure(t *testing.T) {
	calls := 0
	proxy := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		calls++
		if r.Method != stdhttp.MethodConnect || r.Host != "test.invalid:443" {
			t.Error("expected HTTPS CONNECT through proxy")
		}
		w.WriteHeader(stdhttp.StatusForbidden)
	}))
	proxyURL := proxy.URL
	s, err := NewWithLocalProxy(nil, proxyURL)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.rateLimit.enabled = false
	if resp, err := s.Do(context.Background(), NewRequest("https://test.invalid/test")); err == nil {
		resp.Close()
		t.Fatal("rejected CONNECT unexpectedly succeeded")
	}
	if calls != 1 {
		t.Fatalf("CONNECT calls = %d", calls)
	}
	proxy.Close()
	if resp, err := s.Do(context.Background(), NewRequest("https://test.invalid/test")); err == nil {
		resp.Close()
		t.Fatal("unavailable proxy unexpectedly succeeded")
	}
}

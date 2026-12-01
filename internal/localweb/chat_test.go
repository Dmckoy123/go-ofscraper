package localweb

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"gofscraper/internal/auth"
	gohttp "gofscraper/internal/http"
)

const fakeChat = `{"hasMore":true,"list":[{"id":9007199254740993,"text":"<script>example</script>","createdAt":"2026-01-01T00:00:00Z","fromUser":{"id":45},"media":[{"id":11,"type":"photo","canView":true,"files":{"full":{"url":"https://cdn2.onlyfans.com/files/test.jpg?signature=fake"}}},{"id":12,"type":"video","canView":true,"files":{"full":{"url":"https://cdn2.onlyfans.com/files/test.mp4"}}},{"id":13,"type":"photo","canView":false,"files":{"full":{"url":"https://cdn2.onlyfans.com/files/locked.jpg"}}},{"id":14,"type":"video","canView":true,"files":{"drm":{"manifest":{"dash":"example"}}}},{"id":15,"type":"photo","canView":true,"files":{"full":{"url":"http://127.0.0.1/private"}}},{"id":16,"type":"photo","files":{"full":{"url":"https://cdn2.onlyfans.com/files/unknown.jpg"}}}]}]}`

func TestParseChatFixture(t *testing.T) {
	p, err := parseChat(strings.NewReader(fakeChat))
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Messages) != 1 || p.Messages[0].ID != "9007199254740993" || p.NextID != "9007199254740993" || !p.HasMore {
		t.Fatalf("invalid page %#v", p)
	}
	m := p.Messages[0]
	if m.SenderID != "45" || m.Text != "<script>example</script>" || len(m.Media) != 6 {
		t.Fatal("invalid parsed message")
	}
	states := []string{"available", "available", "locked", "protected", "unavailable", "unavailable"}
	for i, state := range states {
		if m.Media[i].State != state {
			t.Errorf("media %d state %q", i, m.Media[i].State)
		}
		if i >= 2 && m.Media[i].URL != "" {
			t.Error("exposed locked or untrusted URL")
		}
	}
}
func TestMediaURLAllowlist(t *testing.T) {
	for _, v := range []struct {
		url string
		ok  bool
	}{{"https://cdn2.onlyfans.com/files/x?token=abc", true}, {"http://cdn2.onlyfans.com/files/x", false}, {"https://cdn2.onlyfans.com.evil.test/x", false}, {"https://cdn2.onlyfans.com@evil.test/x", false}, {"https://cdn2.onlyfans.com:443/x", false}, {"https://127.0.0.1/x", false}, {"https://cdn2.onlyfans.com/x#fragment", false}} {
		if allowedMediaURL(v.url) != v.ok {
			t.Errorf("url validation failed %q", v.url)
		}
	}
}

type chatFake struct {
	calls   int
	request *gohttp.Request
	body    string
	status  int
}

func (f *chatFake) Do(_ context.Context, r *gohttp.Request) (*gohttp.Response, error) {
	f.calls++
	f.request = r
	return &gohttp.Response{StatusCode: f.status, Body: io.NopCloser(strings.NewReader(f.body))}, nil
}
func (f *chatFake) Close() error { return nil }
func TestChatEndpointSignedAndBounded(t *testing.T) {
	rules, err := parseRules(strings.NewReader(string(bundledRules)))
	if err != nil {
		t.Fatal(err)
	}
	fake := &chatFake{status: 200, body: fakeChat}
	s := &Server{address: "127.0.0.1:8080", credentials: &auth.Data{UserID: "123"}, rules: rules, session: fake}
	run := func(body, origin, marker string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/chat", strings.NewReader(body))
		r.Header.Set("Origin", origin)
		r.Header.Set("X-Local-Request", marker)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	for _, body := range []string{`{"chat_id":"../users/me"}`, `{"chat_id":"1","before_id":"2&foo=bar"}`, `{"chat_id":"0"}`, strings.Repeat("x", 4097)} {
		if w := run(body, "http://127.0.0.1:8080", "1"); w.Code != 400 {
			t.Fatal("invalid input accepted")
		}
	}
	if w := run(`{"chat_id":"42"}`, "https://bad.test", "1"); w.Code != 403 {
		t.Fatal("origin accepted")
	}
	if fake.calls != 0 {
		t.Fatal("invalid input sent upstream")
	}
	w := run(`{"chat_id":"42","before_id":"99"}`, "http://127.0.0.1:8080", "1")
	if w.Code != 200 {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	expected := "https://onlyfans.com/api2/v2/chats/42/messages?limit=50&order=desc&skip_users=all&skip_users_dups=1&id=99"
	if fake.calls != 1 || fake.request.URL != expected {
		t.Fatal("wrong target")
	}
	tm, err := strconv.ParseInt(fake.request.Headers["time"], 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	hdr := map[string]string{"user-id": "123"}
	if err = auth.CreateSignAt(expected, hdr, *rules, tm); err != nil || hdr["sign"] != fake.request.Headers["sign"] {
		t.Fatal("signature does not match exact URL")
	}
	if time.Since(time.UnixMilli(tm)) > time.Minute {
		t.Fatal("timestamp stale")
	}
	var page chatPage
	if json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Messages) != 1 {
		t.Fatal("response malformed")
	}
	if strings.Contains(w.Body.String(), "locked.jpg") || strings.Contains(w.Body.String(), "127.0.0.1/private") {
		t.Fatal("restricted URL leaked")
	}
}
func TestExpoChatAuthorization(t *testing.T) {
	rules, err := parseRules(strings.NewReader(string(bundledRules)))
	if err != nil {
		t.Fatal(err)
	}
	fake := &chatFake{status: 200, body: fakeChat}
	s := &Server{address: "192.168.1.4:8443", credentials: &auth.Data{UserID: "123"}, rules: rules, session: fake}
	h := s.expoHandler("secret-token", "https://preview.example")
	for _, tc := range []struct {
		method, origin, token string
		code                  int
	}{{"OPTIONS", "https://preview.example", "", 204}, {"POST", "https://preview.example", "", 401}, {"POST", "https://bad.example", "Bearer secret-token", 403}, {"POST", "https://preview.example", "Bearer secret-token", 200}} {
		r := httptest.NewRequest(tc.method, "https://192.168.1.4:8443/api/chat", strings.NewReader(`{"chat_id":"42"}`))
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Authorization", tc.token)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.code {
			t.Errorf("%s got %d want %d", tc.method, w.Code, tc.code)
		}
	}
	if fake.calls != 1 {
		t.Fatalf("unauthorized chat call count: %d", fake.calls)
	}
}
func TestChatMalformedAndOversizedResponse(t *testing.T) {
	for _, body := range []string{`{}`, `{"list":null}`, `{"list":[{"id":0}]}`, strings.Repeat("x", 2*1024*1024+1)} {
		if _, err := parseChat(strings.NewReader(body)); err == nil {
			t.Fatal("invalid response accepted")
		}
	}
}

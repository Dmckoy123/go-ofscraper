package auth

import "testing"

func TestCookieValueFormats(t *testing.T) {
	tests := []struct {
		input, want string
		valid       bool
	}{
		{"abc123", "sess=abc123", true},
		{"sess=abc123", "sess=abc123", true},
		{"auth_id=123; sess=abc123; other=xyz", "auth_id=123; sess=abc123; other=xyz", true},
		{"sess=abc123; auth_id=123", "sess=abc123; auth_id=123", true},
		{"auth_id=123; other=xyz", "", false},
		{"sess=abc; sess=def", "", false},
		{"abc\r\nInjected: x", "", false},
		{"sess=", "", false},
	}
	for _, tc := range tests {
		data := &Data{Cookie: tc.input, UserAgent: "test", XBC: "x", UserID: "123"}
		err := Validate(data)
		if (err == nil) != tc.valid {
			t.Errorf("valid=%v error=%v", tc.valid, err)
			continue
		}
		if tc.valid && MakeCookies(data) != tc.want {
			t.Error("unexpected Cookie header")
		}
	}
}

func TestOptionalHeaderValidationAndInjection(t *testing.T) {
	base := &Data{Cookie: "fake", UserAgent: "test", XBC: "x", UserID: "123", XHash: "hash-fake", XOfRev: "rev-fake"}
	if err := Validate(base); err != nil {
		t.Fatal(err)
	}
	headers := map[string]string{}
	AddAuthHeaders(headers, base)
	if headers["x-hash"] != "hash-fake" || headers["x-of-rev"] != "rev-fake" {
		t.Fatal("optional headers missing")
	}
	base.XHash = "fake\r\nInjected: x"
	if err := Validate(base); err == nil {
		t.Fatal("accepted invalid x-hash")
	}
	base.XHash = ""
	base.XOfRev = "a\nsecret"
	if err := Validate(base); err == nil {
		t.Fatal("accepted invalid x-of-rev")
	}
}

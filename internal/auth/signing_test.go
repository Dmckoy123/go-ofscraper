package auth

import (
	"strings"
	"testing"
)

func TestCreateSignKnownVector(t *testing.T) {
	p := SignatureParams{StaticParam: "IOtkCISFShmFVwT4iyJ7v4SyOUUyQlW9", Format: "68816:{}:{:x}:6b09a5d9", ChecksumConstant: -1088, ChecksumIndexes: []int{0, 0, 0, 3, 8, 8, 8, 13, 15, 19, 20, 21, 22, 23, 23, 23, 24, 25, 28, 28, 28, 29, 29, 30, 30, 31, 32, 33, 35, 35, 35, 39}}
	headers := map[string]string{"user-id": "123"}
	if err := createSignAt("https://onlyfans.com/api2/v2/users/me", headers, p, 1700000000123); err != nil {
		t.Fatal(err)
	}
	if headers["time"] != "1700000000123" || headers["sign"] != "68816:605ce264a50314dc1637c708a9df231ce4fc1214:479:6b09a5d9" {
		t.Fatalf("incorrect result: %v", headers)
	}
}

func TestFormatsAndErrors(t *testing.T) {
	for _, tc := range []struct {
		format string
		ok     bool
	}{{"a:{}:{:x}:b", true}, {"a:%s:%d:b", true}, {"a:%s:%x:b", true}, {"a:{:x}:{}", false}, {"%s:%d:%d", false}, {"{}:{}", false}, {"{}:{:x}\r\n", false}} {
		p := SignatureParams{StaticParam: "x", Format: tc.format, ChecksumIndexes: []int{0}}
		headers := map[string]string{"user-id": "1"}
		err := createSignAt("https://onlyfans.com/a%2Fb?z=1", headers, p, 1)
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.format, err)
		}
		if err == nil && strings.Contains(headers["sign"], "%!") {
			t.Fatal("malformed formatting")
		}
	}
	p := SignatureParams{StaticParam: "x", Format: "{}:{:x}", ChecksumIndexes: []int{-1}}
	if createSignAt("https://onlyfans.com/", map[string]string{"user-id": "1"}, p, 1) == nil {
		t.Fatal("accepted negative index")
	}
}

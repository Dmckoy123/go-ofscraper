// Package auth contains request signing and authentication helpers.
package auth

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// SignatureParams describes one snapshot of dynamic signing rules.
type SignatureParams struct {
	StaticParam      string
	Format           string
	ChecksumConstant int
	ChecksumIndexes  []int
	AppToken         string
	Prefix           string
	Suffix           string
	RemoveUserID     bool
}

// ValidateSignatureParams rejects unknown templates instead of silently
// producing a malformed signature. Both the common Python template and the
// original Go-style local template are supported.
func ValidateSignatureParams(p SignatureParams) error {
	if p.StaticParam == "" || len(p.StaticParam) > 1024 || len(p.ChecksumIndexes) == 0 || len(p.ChecksumIndexes) > 4096 || p.ChecksumConstant < -1000000000 || p.ChecksumConstant > 1000000000 {
		return fmt.Errorf("invalid signature parameters")
	}
	for _, i := range p.ChecksumIndexes {
		if i < 0 || i >= 40 {
			return fmt.Errorf("invalid signing checksum index")
		}
	}
	if len(p.Format) > 1024 || strings.ContainsAny(p.Format, "\r\n") {
		return fmt.Errorf("invalid signing format")
	}
	if strings.Count(p.Format, "{}") == 1 && strings.Count(p.Format, "{:x}") == 1 {
		rest := strings.Replace(p.Format, "{}", "", 1)
		rest = strings.Replace(rest, "{:x}", "", 1)
		if !strings.ContainsAny(rest, "{}%") && strings.Index(p.Format, "{}") < strings.Index(p.Format, "{:x}") {
			return nil
		}
	}
	if strings.Count(p.Format, "%s") == 1 && (strings.Count(p.Format, "%d")+strings.Count(p.Format, "%x")) == 1 {
		rest := strings.Replace(p.Format, "%s", "", 1)
		rest = strings.Replace(rest, "%d", "", 1)
		rest = strings.Replace(rest, "%x", "", 1)
		if !strings.ContainsAny(rest, "{}%") && strings.Index(p.Format, "%s") < strings.LastIndex(p.Format, "%") {
			return nil
		}
	}
	return fmt.Errorf("unsupported signing format")
}

// CreateSign generates time and sign headers using the current time.
func CreateSign(link string, headers map[string]string, params SignatureParams) error {
	return createSignAt(link, headers, params, time.Now().UnixMilli())
}

// CreateSignAt signs for a specific millisecond timestamp. This is useful for
// comparing a recorded request offline; it does not perform any network I/O.
func CreateSignAt(link string, headers map[string]string, params SignatureParams, timestampMillis int64) error {
	return createSignAt(link, headers, params, timestampMillis)
}

func createSignAt(link string, headers map[string]string, params SignatureParams, now int64) error {
	if err := ValidateSignatureParams(params); err != nil {
		return err
	}
	if headers == nil || headers["user-id"] == "" {
		return fmt.Errorf("missing signing user id")
	}
	u, err := url.Parse(link)
	if err != nil || u.Host == "" || u.Scheme == "" {
		return fmt.Errorf("invalid signing URL")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	timestamp := strconv.FormatInt(now, 10)
	digest := sha1.Sum([]byte(strings.Join([]string{params.StaticParam, timestamp, path, headers["user-id"]}, "\n")))
	hash := hex.EncodeToString(digest[:])
	checksum := params.ChecksumConstant
	for _, idx := range params.ChecksumIndexes {
		checksum += int(hash[idx])
	}
	if checksum < 0 {
		checksum = -checksum
	}
	var sign string
	if strings.Contains(params.Format, "{}") {
		sign = strings.Replace(params.Format, "{}", hash, 1)
		sign = strings.Replace(sign, "{:x}", strconv.FormatInt(int64(checksum), 16), 1)
	} else {
		sign = fmt.Sprintf(params.Format, hash, checksum)
	}
	headers["sign"] = sign
	headers["time"] = timestamp
	return nil
}

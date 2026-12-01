package localweb

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ListenExpo explicitly exposes only the diagnostic API on a private IP over
// TLS. The per-process bearer token is never persisted or placed in a URL.
func ListenExpo(address, publicHost, certPath, keyPath, origin, authPath, rulesPath string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("expo address must be an IPv4 address and port: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || !(ip.IsPrivate() || ip.IsLoopback()) {
		return fmt.Errorf("expo address must be a private or loopback IPv4 address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("invalid expo port")
	}
	if publicHost == "" {
		publicHost = host
	}
	publicHost = strings.ToLower(publicHost)
	if !validExpoHost(publicHost) {
		return fmt.Errorf("expo host must be a valid IPv4 address or DNS hostname")
	}
	if certPath == "" || keyPath == "" {
		return fmt.Errorf("expo mode requires --tls-cert and --tls-key")
	}
	if err := validateOrigin(origin); err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load TLS certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse TLS certificate: %w", err)
	}
	if err := leaf.VerifyHostname(publicHost); err != nil {
		return fmt.Errorf("TLS certificate must include the advertised host: %w", err)
	}

	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return fmt.Errorf("create access token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(tokenBytes[:])
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	_, actualPort, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return err
	}
	actual := net.JoinHostPort(publicHost, actualPort)
	s, err := New(actual, authPath, rulesPath)
	if err != nil {
		return err
	}
	defer s.session.Close()
	handler := s.expoHandler(token, origin)
	server := &http.Server{Handler: handler, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 60 * time.Second}
	fmt.Printf("Expo API: https://%s\nOne-time access token (keep private): %s\n", actual, token)
	return server.ServeTLS(listener, "", "")
}

// validExpoHost validates an advertised DNS name without accepting URL syntax.
func validExpoHost(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return ip.To4() != nil && (ip.IsPrivate() || ip.IsLoopback())
	}
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// validateOrigin accepts one explicit browser origin, never a wildcard.
// An empty origin means native-only (no cross-origin browser access).
func validateOrigin(origin string) error {
	if origin == "" {
		return nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Host, "*") || u.Opaque != "" {
		return fmt.Errorf("expo origin must be one exact HTTPS origin without path, query or wildcard")
	}
	return nil
}

func (s *Server) expoHandler(token, origin string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Add("Vary", "Origin")
		if r.Host != s.address {
			http.Error(w, "invalid host", http.StatusForbidden)
			return
		}
		requestOrigin := r.Header.Get("Origin")
		if requestOrigin != "" {
			if origin == "" || requestOrigin != origin {
				http.Error(w, "invalid origin", http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
		}
		if r.Method == http.MethodOptions {
			if requestOrigin == "" || (r.URL.Path != "/api/status" && r.URL.Path != "/api/check" && r.URL.Path != "/api/chat") {
				http.Error(w, "invalid preflight", http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			// Some Chromium versions preflight public-to-private requests.
			if r.Header.Get("Access-Control-Request-Private-Network") == "true" {
				w.Header().Set("Access-Control-Allow-Private-Network", "true")
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		expected := "Bearer " + token
		if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte(expected)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/status":
			s.status(w, r)
		case "/api/chat":
			copy := r.Clone(r.Context())
			copy.Header.Set("Origin", "http://"+s.address)
			copy.Header.Set("X-Local-Request", "1")
			s.chat(w, copy)
		case "/api/check":
			// The common check handler requires the same-origin marker. This
			// private adapter only supplies it after TLS/token/origin checks.
			copy := r.Clone(r.Context())
			copy.Header.Set("Origin", "http://"+s.address)
			copy.Header.Set("X-Local-Request", "1")
			s.check(w, copy)
		default:
			http.NotFound(w, r)
		}
	})
}

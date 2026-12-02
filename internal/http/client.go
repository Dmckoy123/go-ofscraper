// =============================================================================
// FILE: internal/http/client.go
// PURPOSE: SessionManager HTTP client. Manages connection pooling, auth header
//          injection, rate limiting, and adaptive sleeping for OF API requests.
//          Ports Python managers/sessionmanager/sessionmanager.py.
// =============================================================================

package http

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gofscraper/internal/auth"
	"gofscraper/internal/config/env"
)

// ---------------------------------------------------------------------------
// SessionManager
// ---------------------------------------------------------------------------

// SessionManager wraps an http.Client with auth, rate limiting, and retry.
type SessionManager struct {
	client    *http.Client
	authData  *auth.Data
	rateLimit *RateLimiter
	sleeper   *AdaptiveSleeper
	mu        sync.RWMutex

	// Request counters for stats.
	totalRequests  atomic.Int64
	failedRequests atomic.Int64
}

// New creates a SessionManager with the given auth credentials.
//
// Parameters:
//   - authData: Authentication credentials for request signing.
//
// Returns:
//   - A configured SessionManager.
func New(authData *auth.Data) *SessionManager {
	transport := &http.Transport{
		MaxIdleConns:        env.MaxConnections(),
		MaxIdleConnsPerHost: env.MaxConnections(),
		IdleConnTimeout:     90 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   env.ConnectTimeout(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Never forward a session or custom authentication headers on a redirect.
			// Even a same-host redirect needs a new request signature.
			if len(via) > 0 && isAuthOrigin(via[0].URL) {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	return &SessionManager{
		client:    client,
		authData:  authData,
		rateLimit: NewRateLimiter(env.RateLimitEnabled()),
		sleeper:   NewAdaptiveSleeper(),
	}
}

// LocalProxyURL validates an explicit loopback HTTP inspection proxy. Proxy
// environment variables are ignored; no remote host or credentials are allowed.
func LocalProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("inspection proxy must be http://127.0.0.1:PORT")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || host != "127.0.0.1" {
		return nil, fmt.Errorf("inspection proxy must be http://127.0.0.1:PORT")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("inspection proxy must use a valid port")
	}
	return u, nil
}

// NewWithLocalProxy opts the session into the explicitly validated local proxy.
func NewWithLocalProxy(authData *auth.Data, raw string) (*SessionManager, error) {
	u, err := LocalProxyURL(raw)
	if err != nil {
		return nil, err
	}
	s := New(authData)
	s.client.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	return s, nil
}

// isAuthOrigin deliberately excludes subdomains and non-standard ports.
func isAuthOrigin(u *url.URL) bool {
	return u != nil && strings.EqualFold(u.Scheme, "https") &&
		strings.EqualFold(u.Hostname(), "onlyfans.com") && (u.Port() == "" || u.Port() == "443") && u.User == nil
}

// Do executes an HTTP request with auth headers, rate limiting, and retry.
//
// Parameters:
//   - ctx: Context for cancellation.
//   - req: The request to execute.
//
// Returns:
//   - The Response wrapper, and any error.
func (sm *SessionManager) Do(ctx context.Context, req *Request) (*Response, error) {
	// Apply rate limiting.
	if err := sm.rateLimit.Wait(ctx); err != nil {
		return nil, fmt.Errorf("rate limit wait: %w", err)
	}

	// Apply adaptive sleep if needed.
	sm.sleeper.Sleep(ctx)

	// Build the http.Request.
	httpReq, err := req.Build(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to build request: %w", err)
	}

	// Copy caller headers rather than mutating the reusable Request. Credentials
	// are scoped to the exact HTTPS OnlyFans origin, never media or custom hosts.
	for k, v := range req.Headers {
		httpReq.Header.Set(k, v)
	}
	sm.mu.RLock()
	if sm.authData != nil && isAuthOrigin(httpReq.URL) {
		headers := make(map[string]string)
		auth.AddAuthHeaders(headers, sm.authData)
		for k, v := range headers {
			httpReq.Header.Set(k, v)
		}
	}
	sm.mu.RUnlock()
	if req.OmitUserID {
		httpReq.Header.Del("user-id")
	}

	sm.totalRequests.Add(1)

	// Execute request.
	resp, err := sm.client.Do(httpReq)
	if err != nil {
		sm.failedRequests.Add(1)
		return nil, fmt.Errorf("request failed: %w", err)
	}

	wrapped := &Response{
		StatusCode: resp.StatusCode,
		Headers:    resp.Header,
		Body:       resp.Body,
	}

	// Handle rate limit responses.
	if resp.StatusCode == 429 || resp.StatusCode == 504 {
		sm.sleeper.OnRateLimit()
		slog.Debug("rate limited", "status", resp.StatusCode, "host", httpReq.URL.Hostname())
	}

	// Handle forbidden responses.
	if resp.StatusCode == 403 {
		sm.sleeper.OnForbidden()
		slog.Warn("forbidden response", "status", resp.StatusCode, "host", httpReq.URL.Hostname())
	}

	return wrapped, nil
}

// DoStream executes a request and returns the response body for streaming.
//
// Parameters:
//   - ctx: Context.
//   - req: The request.
//
// Returns:
//   - A StreamResponse for reading the body in chunks, and any error.
func (sm *SessionManager) DoStream(ctx context.Context, req *Request) (*StreamResponse, error) {
	resp, err := sm.Do(ctx, req)
	if err != nil {
		return nil, err
	}

	return &StreamResponse{
		Response: resp,
		Reader:   resp.Body,
	}, nil
}

// Close releases resources held by the session manager.
//
// Returns:
//   - Always nil.
func (sm *SessionManager) Close() error {
	sm.client.CloseIdleConnections()
	return nil
}

// UpdateAuth replaces the auth credentials used for requests.
//
// Parameters:
//   - data: The new auth credentials.
func (sm *SessionManager) UpdateAuth(data *auth.Data) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.authData = data
}

// Stats returns request statistics.
func (sm *SessionManager) Stats() (total, failed int64) {
	return sm.totalRequests.Load(), sm.failedRequests.Load()
}

// ---------------------------------------------------------------------------
// StreamResponse
// ---------------------------------------------------------------------------

// StreamResponse wraps a Response with a streaming reader.
type StreamResponse struct {
	*Response
	Reader io.ReadCloser
}

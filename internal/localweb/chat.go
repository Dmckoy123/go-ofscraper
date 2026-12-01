package localweb

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"gofscraper/internal/auth"
	gohttp "gofscraper/internal/http"
)

// The chat test uses a deliberately small subset of the unverified upstream
// schema. Identifiers are strings so JavaScript cannot round large integers.
type chatMedia struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	State string `json:"state"`
	URL   string `json:"url,omitempty"`
}
type chatMessage struct {
	ID        string      `json:"id"`
	Text      string      `json:"text"`
	CreatedAt string      `json:"created_at"`
	SenderID  string      `json:"sender_id,omitempty"`
	Media     []chatMedia `json:"media"`
}
type chatPage struct {
	Messages []chatMessage `json:"messages"`
	HasMore  bool          `json:"has_more"`
	NextID   string        `json:"next_id,omitempty"`
}

type upstreamFile struct {
	URL string `json:"url"`
}
type upstreamMedia struct {
	ID      json.RawMessage `json:"id"`
	Type    string          `json:"type"`
	CanView *bool           `json:"canView"`
	Files   struct {
		Full   upstreamFile    `json:"full"`
		Source upstreamFile    `json:"source"`
		DRM    json.RawMessage `json:"drm"`
	} `json:"files"`
}
type upstreamMessage struct {
	ID        json.RawMessage `json:"id"`
	Text      string          `json:"text"`
	RawText   string          `json:"rawText"`
	CreatedAt string          `json:"createdAt"`
	FromUser  struct {
		ID json.RawMessage `json:"id"`
	} `json:"fromUser"`
	Media []upstreamMedia `json:"media"`
}

func numericID(s string) bool {
	if len(s) == 0 || len(s) > 20 || s[0] == '0' {
		return false
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}
func rawID(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if raw[0] == '"' {
		if json.Unmarshal(raw, &s) != nil {
			return ""
		}
	} else {
		s = string(raw)
	}
	if !numericID(s) {
		return ""
	}
	return s
}

// CDN URLs are delivered directly to the browser, never fetched by our server.
// A strict allowlist prevents arbitrary URL injection, including local networks.
func allowedMediaURL(raw string) bool {
	if len(raw) > 4096 {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && strings.EqualFold(u.Host, "cdn2.onlyfans.com") && u.User == nil && u.Fragment == "" && u.Opaque == ""
}
func parseChat(body io.Reader) (chatPage, error) {
	var page chatPage
	page.Messages = []chatMessage{}
	data, err := io.ReadAll(io.LimitReader(body, 2*1024*1024+1))
	if err != nil || len(data) > 2*1024*1024 {
		return page, fmt.Errorf("response unavailable or too large")
	}
	var wire struct {
		List       json.RawMessage `json:"list"`
		HasMore    bool            `json:"hasMore"`
		NextLastID json.RawMessage `json:"nextLastId"`
	}
	if err := json.Unmarshal(data, &wire); err != nil || len(wire.List) == 0 || string(wire.List) == "null" {
		return page, fmt.Errorf("unrecognized messages response")
	}
	var messages []upstreamMessage
	if err := json.Unmarshal(wire.List, &messages); err != nil || len(messages) > 100 {
		return page, fmt.Errorf("invalid messages list")
	}
	for _, m := range messages {
		id := rawID(m.ID)
		if id == "" {
			return page, fmt.Errorf("invalid message ID")
		}
		text := m.RawText
		if text == "" {
			text = m.Text
		}
		msg := chatMessage{ID: id, Text: text, CreatedAt: m.CreatedAt, SenderID: rawID(m.FromUser.ID), Media: []chatMedia{}}
		for _, item := range m.Media {
			kind := strings.ToLower(item.Type)
			if kind != "photo" && kind != "video" {
				continue
			}
			out := chatMedia{ID: rawID(item.ID), Type: kind, State: "unavailable"}
			if item.CanView != nil && *item.CanView {
				full := item.Files.Full.URL
				if full == "" {
					full = item.Files.Source.URL
				}
				if allowedMediaURL(full) {
					out.State = "available"
					out.URL = full
				} else if len(item.Files.DRM) > 0 && string(item.Files.DRM) != "null" {
					out.State = "protected"
				}
			} else if item.CanView != nil {
				out.State = "locked"
			}
			msg.Media = append(msg.Media, out)
		}
		page.Messages = append(page.Messages, msg)
	}
	page.HasMore = wire.HasMore
	page.NextID = rawID(wire.NextLastID)
	if page.HasMore && page.NextID == "" && len(page.Messages) > 0 {
		page.NextID = page.Messages[len(page.Messages)-1].ID
	}
	return page, nil
}

// chat loads only one page for the explicitly provided numeric conversation ID.
// No arbitrary URLs, uploads, modifications, or auto-pagination are allowed.
func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("Origin") != "http://"+s.address || r.Header.Get("X-Local-Request") != "1" {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	if s.credentials == nil || s.rules == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "Load an auth file and signing rules first."})
		return
	}
	var input struct {
		ChatID   string `json:"chat_id"`
		BeforeID string `json:"before_id"`
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(data) > 4096 || json.Unmarshal(data, &input) != nil || !numericID(input.ChatID) || (input.BeforeID != "" && !numericID(input.BeforeID)) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Enter a valid numeric conversation ID."})
		return
	}
	target := "https://onlyfans.com/api2/v2/chats/" + input.ChatID + "/messages?limit=50&order=desc&skip_users=all&skip_users_dups=1"
	if input.BeforeID != "" {
		target += "&id=" + input.BeforeID
	}
	req := gohttp.NewRequest(target)
	req.Headers["accept"] = "application/json, text/plain, */*"
	req.Headers["origin"] = "https://onlyfans.com"
	req.Headers["referer"] = "https://onlyfans.com/"
	req.Headers["user-id"] = s.credentials.UserID
	if err := auth.CreateSign(target, req.Headers, *s.rules); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "Unable to sign chat request."})
		return
	}
	resp, err := s.session.Do(r.Context(), req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Chat request failed; check connectivity."})
		return
	}
	defer resp.Close()
	if !resp.IsOK() {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("OnlyFans returned HTTP %d. Diagnostic: %s", resp.StatusCode, summarizeUpstreamError(resp))})
		return
	}
	page, err := parseChat(resp.Body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Chat response format not recognized. No response data was logged."})
		return
	}
	writeJSON(w, http.StatusOK, page)
}

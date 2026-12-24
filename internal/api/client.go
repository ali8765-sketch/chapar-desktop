// Package api talks to the Chapar backend over HTTPS: sign-in with a Google ID token, account status,
// connection profiles, sign-out (D-070). License: GPL-3.0-or-later.
//
// The window uses it for sign-in and status; the helper uses it for Connect, so the profiles go straight
// from the backend into the tunnel and are never shown to the user (D-042).
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	maxBody = 64 << 10 // the largest answer is the two profile links
	timeout = 20 * time.Second
)

// Error is the backend's {"error": code} answer with its HTTP status.
type Error struct {
	Status int
	Code   string
}

func (e *Error) Error() string { return fmt.Sprintf("backend: %s (HTTP %d)", e.Code, e.Status) }

// Codes the window shows a message for.
const (
	NicknameRequired = "nickname_required"
	NicknameTaken    = "nickname_taken"
	InvalidNickname  = "invalid_nickname"
	SignupClosed     = "signup_closed"
	GmailOnly        = "gmail_only"
	Disabled         = "disabled"
	OverQuota        = "over_quota"
	SignedOut        = "signed_out"
	TooMany          = "too_many_attempts"
	FeedbackLimit    = "feedback_limit"
)

// IsCode reports whether err is a backend answer with this code.
func IsCode(err error, code string) bool {
	var e *Error
	return errors.As(err, &e) && e.Code == code
}

// Client calls one backend.
type Client struct {
	base *url.URL
	http *http.Client
}

// Resolver looks up a host's IPv4 address. The helper passes its own, which asks public resolvers
// directly: while the kill switch is armed, the system resolver (another process) is blocked.
type Resolver func(ctx context.Context, host string) (netip.Addr, error)

// Dialer opens a connection; the helper passes one that leaves outside the tunnel.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// New returns a client for an https base URL such as "https://api.example.com". resolve and dial may be
// nil; dial is used only together with resolve.
func New(base string, resolve Resolver, dial Dialer) (*Client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, errors.New("api: the backend address must be a plain https URL") // D-016: no plain-text link
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil // a proxy set in the environment must not see the session token
	// A new connection for every call. A kept-alive connection opened before a tunnel started would be
	// pulled into the tunnel mid-stream and reset (end-to-end test, 2026-12-24); the calls are rare anyway.
	transport.DisableKeepAlives = true
	if resolve != nil {
		if dial == nil {
			dial = (&net.Dialer{Timeout: 10 * time.Second}).DialContext
		}
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ip, err := resolve(ctx, host)
			if err != nil {
				return nil, err
			}
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			return dial(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
		}
	}
	return &Client{
		base: &url.URL{Scheme: "https", Host: u.Host},
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// The backend never redirects; following one could send the token elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// Session is what a successful sign-in returns.
type Session struct {
	Token    string `json:"token"`
	Nickname string `json:"nickname"`
}

// SignIn exchanges a Google ID token for a session. A new account needs a nickname: the first call
// without one fails with NicknameRequired.
func (c *Client) SignIn(ctx context.Context, idToken, nickname string) (Session, error) {
	body := map[string]string{"id_token": idToken}
	if nickname != "" {
		body["nickname"] = nickname
	}
	var s Session
	data, err := c.do(ctx, http.MethodPost, "/api/v1/auth/google", "", body)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(data, &s); err != nil || s.Token == "" {
		return Session{}, errors.New("api: unexpected sign-in answer")
	}
	return s, nil
}

// Me is the account's status.
type Me struct {
	Nickname  string `json:"nickname"`
	Status    string `json:"status"` // "active", "disabled" or "over_quota"
	UsedBytes int64  `json:"used_bytes"`
	Unlimited bool   `json:"unlimited"`
}

func (c *Client) Me(ctx context.Context, token string) (Me, error) {
	var m Me
	data, err := c.do(ctx, http.MethodGet, "/api/v1/me", token, nil)
	if err != nil {
		return m, err
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return Me{}, errors.New("api: unexpected status answer")
	}
	return m, nil
}

// Connect returns the two profile links (Iran and Tor) with a new key for this computer. The previous key
// of this computer stops working; the phone's key is not touched (D-043, D-070).
func (c *Client) Connect(ctx context.Context, token string) (string, error) {
	data, err := c.do(ctx, http.MethodPost, "/api/v1/connect", token, nil)
	return string(data), err
}

// SignOut ends the session; the backend also retires this computer's key.
func (c *Client) SignOut(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/logout", token, nil)
	return err
}

// DeleteAccount removes the account for good; the backend ends every session and key of it.
func (c *Client) DeleteAccount(ctx context.Context, token string) error {
	_, err := c.do(ctx, http.MethodDelete, "/api/v1/me", token, nil)
	return err
}

// SendFeedback sends a message to the admin (D-056). kind is "problem", "idea" or "other".
func (c *Client) SendFeedback(ctx context.Context, token, kind, message, report string) error {
	_, err := c.do(ctx, http.MethodPost, "/api/v1/feedback", token,
		map[string]string{"kind": kind, "message": message, "report": report})
	return err
}

func (c *Client) do(ctx context.Context, method, path, token string, body any) ([]byte, error) {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base.String()+path, reader)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("api: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("api: read answer: %w", err)
	}
	if len(data) > maxBody {
		return nil, errors.New("api: answer too large")
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) != nil || e.Error == "" || strings.ContainsAny(e.Error, "\r\n") {
			e.Error = "unexpected_answer"
		}
		return nil, &Error{Status: resp.StatusCode, Code: e.Error}
	}
	return data, nil
}

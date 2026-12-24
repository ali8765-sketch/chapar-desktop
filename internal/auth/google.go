// Package auth signs the user in with Google in the system browser and returns a Google ID token for the
// backend (D-070). License: GPL-3.0-or-later.
//
// The flow is Google's "installed app" flow: a listener on 127.0.0.1 with a random port receives the
// redirect, PKCE (S256) binds the code to this process, and a random state ties the redirect to this
// sign-in. The Desktop client's secret is not secret (Google says so for installed apps); PKCE and state
// are what protect the code. Only "openid email" is asked for: the backend needs the verified Gmail address
// to check eligibility and the account ID, nothing else (D-041).
package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"time"

	"golang.org/x/oauth2"
)

// GoogleEndpoint is Google's OAuth endpoint (as golang.org/x/oauth2/google has it; that package would pull
// in Google Cloud libraries this app does not need).
var GoogleEndpoint = oauth2.Endpoint{
	AuthURL:   "https://accounts.google.com/o/oauth2/auth",
	TokenURL:  "https://oauth2.googleapis.com/token",
	AuthStyle: oauth2.AuthStyleInParams,
}

// Timeout is how long the user has to finish signing in in the browser.
const Timeout = 5 * time.Minute

// ErrCancelled is returned when the user declines in the browser.
var ErrCancelled = errors.New("sign-in was cancelled in the browser")

const page = `<!doctype html><meta charset="utf-8"><title>Chapar</title>
<body style="font-family:sans-serif;text-align:center;margin-top:20vh"><h2>%s</h2><p>%s</p></body>`

// Client is a Google OAuth client of type "Desktop app".
type Client struct {
	ID     string
	Secret string
	// Endpoint defaults to Google's; tests point it elsewhere.
	Endpoint oauth2.Endpoint
	// Open shows the URL to the user; nil means the system browser.
	Open func(url string) error
}

// SignIn runs the browser flow and returns the ID token. It blocks until the redirect arrives, the user
// cancels, ctx ends, or Timeout passes.
func (c Client) SignIn(ctx context.Context) (string, error) {
	if c.ID == "" {
		return "", errors.New("no Google client ID compiled in")
	}
	endpoint := c.Endpoint
	if endpoint.AuthURL == "" {
		endpoint = GoogleEndpoint
	}
	open := c.Open
	if open == nil {
		open = OpenBrowser
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("sign-in: listen: %w", err)
	}
	cfg := &oauth2.Config{
		ClientID:     c.ID,
		ClientSecret: c.Secret,
		Endpoint:     endpoint,
		RedirectURL:  fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port),
		Scopes:       []string{"openid", "email"},
	}
	state, err := randomString(32)
	if err != nil {
		ln.Close()
		return "", err
	}
	verifier := oauth2.GenerateVerifier()
	authURL := cfg.AuthCodeURL(state,
		oauth2.S256ChallengeOption(verifier),
		oauth2.SetAuthURLParam("prompt", "select_account"), // a shared computer must be able to pick the account
	)

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		// A request without our state is not Google's redirect for this sign-in (another page on this
		// computer can reach 127.0.0.1 too): refuse it and keep waiting.
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		var res result
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch {
		case q.Get("error") == "access_denied":
			res.err = ErrCancelled
			fmt.Fprintf(w, page, "Sign-in cancelled", "You can close this tab.")
		case q.Get("error") != "":
			res.err = errors.New("Google refused the sign-in")
			fmt.Fprintf(w, page, "Sign-in failed", "You can close this tab and try again in Chapar.")
		case q.Get("code") == "":
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		default:
			res.code = q.Get("code")
			fmt.Fprintf(w, page, "Signed in", "You can close this tab and return to Chapar.")
		}
		select {
		case done <- res:
		default: // a second valid redirect: the first one counts
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go srv.Serve(ln)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	if err := open(authURL); err != nil {
		return "", fmt.Errorf("sign-in: open the browser: %w", err)
	}

	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		return "", errors.New("sign-in timed out")
	}
	if res.err != nil {
		return "", res.err
	}
	tok, err := cfg.Exchange(ctx, res.code, oauth2.VerifierOption(verifier))
	if err != nil {
		return "", fmt.Errorf("sign-in: token exchange: %w", err)
	}
	idToken, _ := tok.Extra("id_token").(string)
	if idToken == "" {
		return "", errors.New("sign-in: Google returned no ID token")
	}
	return idToken, nil
}

// OpenBrowser opens a page of Google's sign-in or of GitHub (source code, downloads) in the default browser. The URL is passed as one
// argument and never through a shell (on Windows, "cmd /c start" would split it at "&").
func OpenBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || (u.Host != "accounts.google.com" && u.Host != "github.com") {
		return errors.New("refusing to open an unexpected URL")
	}
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", raw).Start()
	case "linux":
		return exec.Command("xdg-open", raw).Start()
	}
	return fmt.Errorf("unsupported system %s", runtime.GOOS)
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

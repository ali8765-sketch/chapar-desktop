package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// fakeGoogle is a token endpoint that checks the PKCE verifier against the challenge the browser saw.
type fakeGoogle struct {
	t         *testing.T
	challenge string
	server    *httptest.Server
	idToken   string
}

func newFakeGoogle(t *testing.T) *fakeGoogle {
	g := &fakeGoogle{t: t, idToken: "id-token-1"}
	g.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		verifier := r.Form.Get("code_verifier")
		if r.Form.Get("code") != "the-code" || verifier == "" || oauth2.S256ChallengeFromVerifier(verifier) != g.challenge {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "a", "token_type": "Bearer", "expires_in": 3600, "id_token": g.idToken})
	}))
	t.Cleanup(g.server.Close)
	return g
}

func (g *fakeGoogle) client(browser func(auth *url.URL) (*http.Response, error)) Client {
	return Client{
		ID:       "456-def.apps.googleusercontent.com",
		Secret:   "not-secret",
		Endpoint: oauth2.Endpoint{AuthURL: "https://accounts.google.com/o/oauth2/auth", TokenURL: g.server.URL},
		Open: func(raw string) error {
			u, err := url.Parse(raw)
			if err != nil {
				return err
			}
			q := u.Query()
			if q.Get("code_challenge_method") != "S256" || q.Get("scope") != "openid email" || q.Get("prompt") != "select_account" {
				g.t.Errorf("unexpected auth URL %s", raw)
			}
			if !strings.HasPrefix(q.Get("redirect_uri"), "http://127.0.0.1:") {
				g.t.Errorf("redirect is not loopback: %s", q.Get("redirect_uri"))
			}
			g.challenge = q.Get("code_challenge")
			go func() {
				resp, err := browser(u)
				if err == nil {
					resp.Body.Close()
				}
			}()
			return nil
		},
	}
}

func redirect(u *url.URL, values url.Values) (*http.Response, error) {
	return http.Get(u.Query().Get("redirect_uri") + "?" + values.Encode())
}

func TestSignInReturnsTheIDToken(t *testing.T) {
	g := newFakeGoogle(t)
	c := g.client(func(u *url.URL) (*http.Response, error) {
		return redirect(u, url.Values{"state": {u.Query().Get("state")}, "code": {"the-code"}})
	})
	tok, err := c.SignIn(context.Background())
	if err != nil || tok != "id-token-1" {
		t.Fatalf("got %q, %v", tok, err)
	}
}

func TestARedirectWithoutTheStateIsIgnored(t *testing.T) {
	g := newFakeGoogle(t)
	c := g.client(func(u *url.URL) (*http.Response, error) {
		resp, err := redirect(u, url.Values{"state": {"forged"}, "code": {"attacker-code"}})
		if err != nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("forged redirect: %v %v", resp, err)
		}
		return redirect(u, url.Values{"state": {u.Query().Get("state")}, "code": {"the-code"}})
	})
	if tok, err := c.SignIn(context.Background()); err != nil || tok != "id-token-1" {
		t.Fatalf("got %q, %v", tok, err)
	}
}

func TestCancellingInTheBrowser(t *testing.T) {
	g := newFakeGoogle(t)
	c := g.client(func(u *url.URL) (*http.Response, error) {
		return redirect(u, url.Values{"state": {u.Query().Get("state")}, "error": {"access_denied"}})
	})
	if _, err := c.SignIn(context.Background()); !errors.Is(err, ErrCancelled) {
		t.Fatalf("got %v", err)
	}
}

func TestNoIDTokenIsAnError(t *testing.T) {
	g := newFakeGoogle(t)
	g.idToken = ""
	c := g.client(func(u *url.URL) (*http.Response, error) {
		return redirect(u, url.Values{"state": {u.Query().Get("state")}, "code": {"the-code"}})
	})
	if _, err := c.SignIn(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSignInEndsWithTheContext(t *testing.T) {
	g := newFakeGoogle(t)
	c := g.client(func(u *url.URL) (*http.Response, error) { return nil, errors.New("user never comes back") })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := c.SignIn(ctx); err == nil {
		t.Fatal("expected a timeout")
	}
}

func TestOpenBrowserRefusesOtherURLs(t *testing.T) {
	for _, u := range []string{"http://accounts.google.com/x", "https://evil.example/x", "file:///etc/passwd", "https://accounts.google.com.evil.example/"} {
		if OpenBrowser(u) == nil {
			t.Errorf("opened %s", u)
		}
	}
}

package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

// testClient points a client at an httptest TLS server through the resolver hook, as the helper does.
func testClient(t *testing.T, h http.HandlerFunc) *Client {
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	addr := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "https://"))
	c, err := New("https://backend.test:"+strconv.Itoa(int(addr.Port())), func(_ context.Context, host string) (netip.Addr, error) {
		if host != "backend.test" {
			t.Errorf("resolved %q", host)
		}
		return addr.Addr(), nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	tr := c.http.Transport.(*http.Transport)
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // the test server's own certificate
	return c
}

func TestNewRefusesAnythingButAPlainHTTPSURL(t *testing.T) {
	for _, base := range []string{"http://x.example", "https://", "https://u:p@x.example", "https://x.example/api", "https://x.example?a=1", "ftp://x"} {
		if _, err := New(base, nil, nil); err == nil {
			t.Errorf("accepted %q", base)
		}
	}
	if _, err := New("https://x.example/", nil, nil); err != nil {
		t.Error(err)
	}
}

func TestSignInSendsTheTokenAndNickname(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/v1/auth/google" || r.Method != http.MethodPost || body["id_token"] != "idt" || body["nickname"] != "sun_1" {
			t.Errorf("unexpected request %s %s %v", r.Method, r.URL.Path, body)
		}
		w.Write([]byte(`{"token":"sess","nickname":"sun_1"}`))
	})
	s, err := c.SignIn(context.Background(), "idt", "sun_1")
	if err != nil || s.Token != "sess" || s.Nickname != "sun_1" {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestBackendErrorsKeepTheirCode(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"error":"nickname_required"}`))
	})
	_, err := c.SignIn(context.Background(), "idt", "")
	if !IsCode(err, NicknameRequired) {
		t.Fatalf("got %v", err)
	}
}

func TestConnectSendsTheSessionAndReturnsTheProfiles(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sess" || r.URL.Path != "/api/v1/connect" {
			t.Errorf("unexpected request %v %s", r.Header, r.URL.Path)
		}
		w.Write([]byte("vless://a\nvless://b"))
	})
	text, err := c.Connect(context.Background(), "sess")
	if err != nil || text != "vless://a\nvless://b" {
		t.Fatalf("%q %v", text, err)
	}
}

func TestFeedbackSendsTheMessage(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/api/v1/feedback" || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer tok" ||
			body["kind"] != "idea" || body["message"] != "سلام" || body["report"] != "app" || len(body) != 3 {
			t.Errorf("unexpected request %s %s %v", r.Method, r.URL.Path, body)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if err := c.SendFeedback(context.Background(), "tok", "idea", "سلام", "app"); err != nil {
		t.Fatal(err)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/connect" {
			t.Errorf("followed a redirect to %s", r.URL.Path)
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	if _, err := c.Connect(context.Background(), "sess"); err == nil {
		t.Fatal("a redirect must be an error")
	}
}

func TestOversizedAnswersAreRefused(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Repeat("x", maxBody+1)))
	})
	if _, err := c.Connect(context.Background(), "sess"); err == nil {
		t.Fatal("expected an error")
	}
}

func TestGarbageErrorsBecomeUnexpected(t *testing.T) {
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		w.Write([]byte("<html>proxy error</html>"))
	})
	_, err := c.Me(context.Background(), "sess")
	if !IsCode(err, "unexpected_answer") {
		t.Fatalf("got %v", err)
	}
}

func TestEveryCallOpensItsOwnConnection(t *testing.T) {
	// A connection kept from before the tunnel started would be reset once the tunnel routes it.
	peers := make(chan string, 2)
	c := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		peers <- r.RemoteAddr
		w.Write([]byte("ok"))
	})
	for range 2 {
		if _, err := c.Connect(context.Background(), "sess"); err != nil {
			t.Fatal(err)
		}
	}
	if a, b := <-peers, <-peers; a == b {
		t.Fatalf("both calls used the connection from %s", a)
	}
}

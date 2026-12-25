package ui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/session"
)

type fakeBackend struct {
	known     bool // the account exists
	signOut   error
	deleteErr error
	calls     []string

	feedbackErr error
}

func (b *fakeBackend) SignIn(_ context.Context, idToken, nickname string) (api.Session, error) {
	b.calls = append(b.calls, "signin "+idToken+" "+nickname)
	if !b.known && nickname == "" {
		return api.Session{}, &api.Error{Status: 409, Code: api.NicknameRequired}
	}
	if nickname == "taken" {
		return api.Session{}, &api.Error{Status: 409, Code: api.NicknameTaken}
	}
	if nickname == "" {
		nickname = "old_name"
	}
	return api.Session{Token: "tok", Nickname: nickname}, nil
}
func (b *fakeBackend) SignOut(context.Context, string) error {
	b.calls = append(b.calls, "signout")
	return b.signOut
}
func (b *fakeBackend) DeleteAccount(context.Context, string) error {
	b.calls = append(b.calls, "delete")
	return b.deleteErr
}

func (b *fakeBackend) SendFeedback(_ context.Context, token, kind, message, report string) error {
	b.calls = append(b.calls, "feedback "+token+" "+kind+" "+message+" | "+report)
	return b.feedbackErr
}

type env struct {
	*App
	backend *fakeBackend
	reqs    []helper.Request
	resp    helper.Response
	err     error
	opened  []string
}

func newEnv(t *testing.T, change func(*Config)) *env {
	t.Helper()
	e := &env{backend: &fakeBackend{}, resp: helper.Response{OK: true}}
	cfg := Config{
		Store: session.Store{Dir: t.TempDir()}, Backend: e.backend, Version: "0.1.0", Repo: "o/r",
		Google: func(context.Context) (string, error) { return "idt", nil },
		Helper: func(r helper.Request) (helper.Response, error) { e.reqs = append(e.reqs, r); return e.resp, e.err },
		Open:   func(u string) error { e.opened = append(e.opened, u); return nil },
	}
	if change != nil {
		change(&cfg)
	}
	e.App = New(cfg)
	return e
}

func (e *env) signedIn(t *testing.T) {
	t.Helper()
	if err := e.cfg.Store.Save(session.Session{Token: "tok", Nickname: "nick"}); err != nil {
		t.Fatal(err)
	}
}

func want(t *testing.T, what, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %q, want %q", what, got, want)
	}
}

func TestNewAccountChoosesANickname(t *testing.T) {
	e := newEnv(t, nil)
	want(t, "nickname before sign-in", e.SetNickname("ali"), codeExpired)
	want(t, "sign-in", e.SignIn(), api.NicknameRequired)
	if e.State().SignedIn {
		t.Fatal("signed in without an account")
	}
	want(t, "taken", e.SetNickname("taken"), api.NicknameTaken)
	want(t, "nickname", e.SetNickname("free_one"), "")
	if st := e.State(); !st.SignedIn || st.Nickname != "free_one" {
		t.Fatalf("state %+v", st)
	}
	want(t, "the ID token is used once", e.SetNickname("again"), codeExpired)
}

func TestExistingAccountSignsIn(t *testing.T) {
	e := newEnv(t, nil)
	e.backend.known = true
	want(t, "sign-in", e.SignIn(), "")
	want(t, "nickname", e.State().Nickname, "old_name")
}

func TestCancelSignIn(t *testing.T) {
	waiting := make(chan struct{})
	e := newEnv(t, func(c *Config) {
		c.Google = func(ctx context.Context) (string, error) {
			close(waiting)
			<-ctx.Done()
			return "", errors.New("sign-in timed out")
		}
	})
	got := make(chan string)
	go func() { got <- e.SignIn() }()
	<-waiting
	e.CancelSignIn()
	select {
	case code := <-got:
		want(t, "cancelled sign-in", code, codeCancelled)
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
}

func TestErrorsBecomeCodes(t *testing.T) {
	want(t, "backend", backendCode(fmt.Errorf("x: %w", &api.Error{Code: api.GmailOnly})), api.GmailOnly)
	want(t, "network", backendCode(errors.New("dial tcp: timeout")), codeNetwork)
}

func TestConnect(t *testing.T) {
	e := newEnv(t, nil)
	want(t, "not signed in", e.Connect("iran"), api.SignedOut)
	if len(e.reqs) != 0 {
		t.Fatal("the helper was asked without a session")
	}
	e.signedIn(t)
	want(t, "connect", e.Connect("tor"), "")
	if r := e.reqs[0]; r.Cmd != "connect" || r.Mode != "tor" || r.Token != "tok" || r.Profiles != "" {
		t.Fatalf("request %+v", r)
	}
	e.resp = helper.Response{Code: api.Disabled}
	want(t, "disabled", e.Connect("iran"), api.Disabled)
	e.resp = helper.Response{Error: "dial 192.0.2.1: timeout"}
	want(t, "no raw errors", e.Connect("iran"), "connect")
	e.err = fmt.Errorf("%w: no such file", helper.ErrUnavailable)
	want(t, "helper down", e.Connect("iran"), codeHelper)
	if st := e.State(); st.Helper || !st.SignedIn {
		t.Fatalf("state %+v", st)
	}
	e.err, e.resp = nil, helper.Response{Code: api.SignedOut}
	want(t, "session ended", e.Connect("iran"), api.SignedOut)
	if e.State().SignedIn {
		t.Fatal("the ended session was kept")
	}
}

func TestSignOutWorksOfflineAndDisconnectsFirst(t *testing.T) {
	e := newEnv(t, nil)
	e.signedIn(t)
	e.backend.signOut = errors.New("no network")
	want(t, "sign-out", e.SignOut(), "")
	if len(e.reqs) != 1 || e.reqs[0].Cmd != "disconnect" {
		t.Fatalf("requests %+v", e.reqs)
	}
	if e.State().SignedIn {
		t.Fatal("still signed in")
	}
}

func TestDeleteAccountReportsFailure(t *testing.T) {
	e := newEnv(t, nil)
	e.signedIn(t)
	e.backend.deleteErr = errors.New("no network")
	want(t, "offline", e.DeleteAccount(), codeNetwork)
	if !e.State().SignedIn {
		t.Fatal("the session is gone although the account exists")
	}
	e.backend.deleteErr = nil
	want(t, "delete", e.DeleteAccount(), "")
	if e.State().SignedIn {
		t.Fatal("still signed in")
	}
	// An ended session: nothing was deleted, and the user must hear that.
	e.signedIn(t)
	e.backend.deleteErr = &api.Error{Status: 401, Code: api.SignedOut}
	want(t, "ended session", e.DeleteAccount(), codeNotDeleted)
	if e.State().SignedIn {
		t.Fatal("the ended session is still stored")
	}
}

func TestPrefs(t *testing.T) {
	e := newEnv(t, nil)
	if p := e.Prefs(); p != (Prefs{Mode: "iran", Version: "0.1.0"}) {
		t.Fatalf("defaults %+v", p)
	}
	e.SavePrefs("tor")
	if p := e.Prefs(); p.Mode != "tor" {
		t.Fatalf("saved %+v", p)
	}
	e.SavePrefs("direct")
	if p := e.Prefs(); p.Mode != "iran" {
		t.Fatalf("unknown values kept: %+v", p)
	}
}

func TestCheckNeedsARealAnswer(t *testing.T) {
	status := http.StatusNoContent
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	defer srv.Close()
	e := newEnv(t, func(c *Config) { c.ProbeURLs = []string{"http://127.0.0.1:1/", srv.URL} })
	if !e.Check() {
		t.Fatal("the second address answered 204")
	}
}

func TestNewVersion(t *testing.T) {
	for tag, wantV := range map[string]string{
		"v0.2.0": "0.2.0", "v0.1.0": "", "v0.0.9": "", "0.1.10": "0.1.10", "v1.0.0-rc1": "", "<script>": "",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprintf(w, `{"tag_name":%q}`, tag)
		}))
		e := newEnv(t, func(c *Config) { c.LatestURL = srv.URL })
		want(t, tag, e.NewVersion(), wantV)
		srv.Close()
	}
	if newer("v1.0.0", "dev") {
		t.Fatal("a development build must not offer updates")
	}
}

func TestLinksGoToTheRepository(t *testing.T) {
	e := newEnv(t, nil)
	e.OpenDownloads()
	e.OpenSource()
	if len(e.opened) != 2 || e.opened[0] != "https://github.com/o/r/releases/latest" || e.opened[1] != "https://github.com/o/r" {
		t.Fatalf("opened %v", e.opened)
	}
}

func TestRulesAndModeAreKeptTogether(t *testing.T) {
	e := newEnv(t, nil)
	if e.Prefs().Rules {
		t.Fatal("agreed without asking")
	}
	e.SavePrefs("tor")
	want(t, "accept", e.AcceptRules(), "")
	if p := e.Prefs(); !p.Rules || p.Mode != "tor" {
		t.Fatalf("after agreeing: %+v", p)
	}
	e.SavePrefs("iran")
	if p := e.Prefs(); !p.Rules || p.Mode != "iran" || p.Version != "0.1.0" {
		t.Fatalf("after a mode change: %+v", p)
	}
	// A damaged file: ask again.
	if err := os.WriteFile(e.prefsPath(), []byte(`{"rules":true,"mode":7}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if p := e.Prefs(); p.Rules || p.Mode != "iran" {
		t.Fatalf("damaged file: %+v", p)
	}
	blocked := newEnv(t, func(c *Config) {
		file := filepath.Join(t.TempDir(), "file")
		if err := os.WriteFile(file, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		c.Store.Dir = filepath.Join(file, "sub")
	})
	want(t, "accept without a place to save it", blocked.AcceptRules(), codeFailed)
}

func TestSendMessage(t *testing.T) {
	e := newEnv(t, nil)
	want(t, "signed out", e.SendMessage("idea", "hello"), api.SignedOut)
	e.signedIn(t)
	for _, bad := range [][2]string{{"bug", "x"}, {"", "x"}, {"idea", ""}, {"idea", " \n\t"}, {"idea", "a\xff"}, {"idea", strings.Repeat("ب", 1001)}} {
		want(t, fmt.Sprintf("%.20q", bad), e.SendMessage(bad[0], bad[1]), codeFailed)
	}
	if len(e.backend.calls) != 0 {
		t.Fatalf("sent anyway: %.80q", e.backend.calls)
	}
	want(t, "longest", e.SendMessage("other", strings.Repeat("ب", 1000)+"\n"), "")
	want(t, "message", e.SendMessage("problem", "  سلام\nline 2 "), "")
	want(t, "sent", e.backend.calls[1], "feedback tok problem سلام\nline 2 | Computer app 0.1.0, "+runtime.GOOS)

	e.backend.feedbackErr = &api.Error{Status: 429, Code: api.FeedbackLimit}
	want(t, "limit", e.SendMessage("idea", "x"), api.FeedbackLimit)
	e.backend.feedbackErr = errors.New("dial")
	want(t, "no network", e.SendMessage("idea", "x"), codeNetwork)
	if !e.State().SignedIn {
		t.Fatal("a failed message must not sign out")
	}
	e.backend.feedbackErr = &api.Error{Status: 401, Code: api.SignedOut}
	want(t, "ended session", e.SendMessage("idea", "x"), api.SignedOut)
	if e.State().SignedIn {
		t.Fatal("the ended session is still stored")
	}
}

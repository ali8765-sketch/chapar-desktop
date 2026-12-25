// Package ui is what the window can do: its page calls the exported methods of App (window.go.ui.App).
// License: GPL-3.0-or-later.
//
// Methods answer with a short code the page has a text for ("" means success), never with a raw error:
// errors can contain addresses, and the user cannot do anything with them.
package ui

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/auth"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/session"
)

// Codes of this package; the backend's codes (package api) are passed on as they are.
const (
	codeFailed    = "failed"
	codeCancelled = "cancelled"
	codeNetwork   = "network"
	codeInsecure  = "insecure"
	codeHelper    = "helper"
	codeExpired   = "expired"

	codeNotDeleted = "not_deleted" // the session had ended, so the backend deleted nothing
)

// Backend is the part of api.Client the window uses.
type Backend interface {
	SignIn(ctx context.Context, idToken, nickname string) (api.Session, error)
	SignOut(ctx context.Context, token string) error
	DeleteAccount(ctx context.Context, token string) error
	SendFeedback(ctx context.Context, token, kind, message, report string) error
}

// Config is everything App depends on.
type Config struct {
	Store   session.Store // the preferences are kept next to the session
	Backend Backend
	Google  func(ctx context.Context) (idToken string, err error)
	Helper  func(helper.Request) (helper.Response, error)
	Open    func(url string) error
	HTTP    *http.Client // for the internet check and the version check
	Version string
	Repo    string // "owner/name" on GitHub, or empty
	// ProbeURLs answer 204 when the internet works; tests replace them.
	ProbeURLs []string
	LatestURL string
}

// App is bound to the page.
type App struct {
	cfg Config

	mu      sync.Mutex
	cancel  context.CancelFunc // of the sign-in that waits for the browser
	idToken string             // of a new account that still has to choose a nickname

	prefsMu sync.Mutex // two changes of prefs.json must not undo each other
}

// New returns the App. HTTP, ProbeURLs and LatestURL have defaults.
func New(cfg Config) *App {
	if cfg.HTTP == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.Proxy = nil
		t.DisableKeepAlives = true // a connection from before the tunnel must not be reused inside it
		cfg.HTTP = &http.Client{Transport: t, Timeout: 8 * time.Second}
	}
	if cfg.ProbeURLs == nil {
		cfg.ProbeURLs = []string{"https://www.gstatic.com/generate_204", "https://www.google.com/generate_204"}
	}
	if cfg.LatestURL == "" && cfg.Repo != "" {
		cfg.LatestURL = "https://api.github.com/repos/" + cfg.Repo + "/releases/latest"
	}
	return &App{cfg: cfg}
}

// State is what the main screen shows.
type State struct {
	SignedIn   bool   `json:"signedIn"`
	Nickname   string `json:"nickname"`
	Connected  bool   `json:"connected"`
	Mode       string `json:"mode"`
	KillSwitch bool   `json:"killSwitch"`
	Helper     bool   `json:"helper"`
}

// State reads the session file and asks the helper.
func (a *App) State() State {
	var st State
	if sess, err := a.cfg.Store.Load(); err == nil {
		st.SignedIn, st.Nickname = true, sess.Nickname
	}
	if resp, err := a.cfg.Helper(helper.Request{Cmd: "status"}); err == nil {
		st.Helper, st.Connected, st.Mode, st.KillSwitch = true, resp.Connected, resp.Mode, resp.KillSwitch
	}
	return st
}

// Prefs are the user's choices on this computer.
type Prefs struct {
	Mode    string `json:"mode"`
	Rules   bool   `json:"rules,omitempty"` // the user agreed to the rules on this computer
	Version string `json:"version,omitempty"`
}

func (a *App) prefsPath() string { return filepath.Join(a.cfg.Store.Dir, "prefs.json") }

// Prefs returns the saved choices, or the defaults.
func (a *App) Prefs() Prefs {
	a.prefsMu.Lock()
	defer a.prefsMu.Unlock()
	return a.readPrefs()
}

func (a *App) readPrefs() Prefs {
	var p Prefs
	if data, err := os.ReadFile(a.prefsPath()); err == nil && json.Unmarshal(data, &p) != nil {
		p = Prefs{} // a damaged file means the defaults
	}
	return Prefs{Mode: cleanMode(p.Mode), Rules: p.Rules, Version: a.cfg.Version}
}

func (a *App) changePrefs(change func(*Prefs)) error {
	a.prefsMu.Lock()
	defer a.prefsMu.Unlock()
	p := a.readPrefs()
	p.Version = ""
	change(&p)
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(a.cfg.Store.Dir, 0o700); err != nil {
		return err
	}
	return os.WriteFile(a.prefsPath(), data, 0o600)
}

// SavePrefs stores the chosen mode; losing it is not worth an error message.
func (a *App) SavePrefs(mode string) {
	if err := a.changePrefs(func(p *Prefs) { p.Mode = cleanMode(mode) }); err != nil {
		log.Println("preferences not saved:", err)
	}
}

// AcceptRules remembers that the user agreed not to misuse the service; the page asks before the first Connect.
func (a *App) AcceptRules() string {
	if err := a.changePrefs(func(p *Prefs) { p.Rules = true }); err != nil {
		log.Println("agreement not saved:", err)
		return codeFailed
	}
	return ""
}

func cleanMode(mode string) string {
	if mode == "tor" {
		return mode
	}
	return "iran"
}

// SignIn opens the browser and waits. A new account gets api.NicknameRequired; SetNickname finishes it.
func (a *App) SignIn() string {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.mu.Lock()
	if a.cancel != nil {
		a.cancel()
	}
	a.cancel, a.idToken = cancel, ""
	a.mu.Unlock()

	idToken, err := a.cfg.Google(ctx)
	switch {
	case ctx.Err() != nil, errors.Is(err, auth.ErrCancelled):
		return codeCancelled
	case err != nil:
		log.Println("sign-in:", err)
		return codeFailed
	}
	code := a.exchange(idToken, "")
	if code == api.NicknameRequired {
		a.mu.Lock()
		a.idToken = idToken
		a.mu.Unlock()
	}
	return code
}

// CancelSignIn ends a waiting SignIn.
func (a *App) CancelSignIn() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}

// SetNickname creates the account of the sign-in that needed a nickname.
func (a *App) SetNickname(name string) string {
	a.mu.Lock()
	idToken := a.idToken
	a.mu.Unlock()
	if idToken == "" {
		return codeExpired
	}
	code := a.exchange(idToken, name)
	switch code {
	case "":
		a.mu.Lock()
		a.idToken = ""
		a.mu.Unlock()
	case "invalid_token": // Google's token lives for an hour
		return codeExpired
	}
	return code
}

func (a *App) exchange(idToken, nickname string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := a.cfg.Backend.SignIn(ctx, idToken, nickname)
	if err != nil {
		return backendCode(err)
	}
	if err := a.cfg.Store.Save(session.Session{Token: s.Token, Nickname: s.Nickname}); err != nil {
		log.Println("session not saved:", err)
		return codeFailed
	}
	return ""
}

func backendCode(err error) string {
	var e *api.Error
	if errors.As(err, &e) {
		return e.Code
	}
	var cert *tls.CertificateVerificationError
	if errors.As(err, &cert) {
		return codeInsecure
	}
	return codeNetwork
}

// Connect starts the tunnel, or switches the mode of a running one.
func (a *App) Connect(mode string) string {
	sess, err := a.cfg.Store.Load()
	if err != nil {
		return api.SignedOut
	}
	code := a.ask(helper.Request{Cmd: "connect", Mode: mode, Token: sess.Token})
	if code == api.SignedOut {
		_ = a.cfg.Store.Delete() // the backend ended the session: account deleted, or signed out elsewhere
	}
	return code
}

// Disconnect stops the tunnel and unblocks the network.
func (a *App) Disconnect() string { return a.ask(helper.Request{Cmd: "disconnect"}) }

func (a *App) ask(req helper.Request) string {
	resp, err := a.cfg.Helper(req)
	switch {
	case errors.Is(err, helper.ErrUnavailable):
		return codeHelper
	case err != nil:
		return codeFailed
	case resp.OK:
		return ""
	case resp.Code != "":
		return resp.Code
	}
	return "connect" // the page shows its general text for this
}

// Check reports whether the internet answers through the tunnel. "Connected" alone only says that the tunnel
// is up on this computer (D-068). The kill switch makes sure the question cannot leave outside it.
func (a *App) Check() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		for _, url := range a.cfg.ProbeURLs {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				return false
			}
			resp, err := a.cfg.HTTP.Do(req)
			if err != nil {
				continue
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent {
				return true
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
	return false
}

// SignOut disconnects first, so the network is not left blocked by a tunnel whose key is retired. The
// session file goes in any case: "sign out" must work without internet too.
func (a *App) SignOut() string {
	sess, err := a.cfg.Store.Load()
	if err != nil {
		return ""
	}
	if code := a.Disconnect(); code != "" {
		log.Println("sign-out: could not disconnect first:", code)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := a.cfg.Backend.SignOut(ctx, sess.Token); err != nil {
		log.Println("sign-out: the backend did not confirm:", backendCode(err))
	}
	if err := a.cfg.Store.Delete(); err != nil {
		return codeFailed
	}
	return ""
}

// DeleteAccount removes the account for good. Unlike SignOut it reports a failure and keeps the session:
// the user must know that the account still exists. An ended session proves nothing about the account, so it
// is reported too (codeNotDeleted) instead of looking like a success.
func (a *App) DeleteAccount() string {
	sess, err := a.cfg.Store.Load()
	if err != nil {
		return api.SignedOut
	}
	if code := a.Disconnect(); code != "" && code != codeHelper {
		return code
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := a.cfg.Backend.DeleteAccount(ctx, sess.Token); api.IsCode(err, api.SignedOut) {
		_ = a.cfg.Store.Delete()
		return codeNotDeleted
	} else if err != nil {
		return backendCode(err)
	}
	if err := a.cfg.Store.Delete(); err != nil {
		return codeFailed
	}
	return ""
}

const maxMessage = 1000 // characters, the backend's limit

// SendMessage sends a message to the admin. The app's version and system go with it; the page says so.
func (a *App) SendMessage(kind, text string) string {
	text = strings.TrimSpace(text)
	if n := utf8.RuneCountInString(text); n == 0 || n > maxMessage || !utf8.ValidString(text) {
		return codeFailed
	}
	switch kind {
	case "problem", "idea", "other":
	default:
		return codeFailed
	}
	sess, err := a.cfg.Store.Load()
	if err != nil {
		return api.SignedOut
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	report := "Computer app " + a.cfg.Version + ", " + runtime.GOOS
	if err := a.cfg.Backend.SendFeedback(ctx, sess.Token, kind, text, report); err != nil {
		code := backendCode(err)
		if code == api.SignedOut {
			_ = a.cfg.Store.Delete()
		}
		return code
	}
	return ""
}

var versionPattern = regexp.MustCompile(`^v?(\d{1,6})\.(\d{1,6})\.(\d{1,6})$`)

// NewVersion returns the latest published version when it is newer than this one, else "".
func (a *App) NewVersion() string {
	if a.cfg.LatestURL == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.cfg.LatestURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := a.cfg.HTTP.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var latest struct {
		Tag string `json:"tag_name"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&latest) != nil {
		return ""
	}
	if !newer(latest.Tag, a.cfg.Version) {
		return ""
	}
	return strings.TrimPrefix(latest.Tag, "v")
}

// newer compares "1.2.3" versions; anything else (a "dev" build, a strange tag) is never newer.
func newer(latest, current string) bool {
	l, c := versionPattern.FindStringSubmatch(latest), versionPattern.FindStringSubmatch(current)
	if l == nil || c == nil {
		return false
	}
	for i := 1; i <= 3; i++ {
		x, _ := strconv.Atoi(l[i])
		y, _ := strconv.Atoi(c[i])
		if x != y {
			return x > y
		}
	}
	return false
}

// OpenDownloads opens the download page; the user installs the new version like the first one.
func (a *App) OpenDownloads() { a.openRepo("/releases/latest") }

// OpenSource opens the public source code (GPL-3.0).
func (a *App) OpenSource() { a.openRepo("") }

func (a *App) openRepo(path string) {
	if a.cfg.Repo == "" {
		return
	}
	if err := a.cfg.Open("https://github.com/" + a.cfg.Repo + path); err != nil {
		log.Println("browser:", err)
	}
}

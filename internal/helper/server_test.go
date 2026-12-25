//go:build linux

package helper

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/profile"
)

type fakeEngine struct {
	mu      sync.Mutex
	running bool
	started []profile.Mode
	stops   int
	failErr error
	onStart func()
}

func (f *fakeEngine) Start(_ context.Context, p profile.Profile) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.onStart != nil {
		f.onStart()
	}
	if f.failErr != nil {
		return f.failErr
	}
	f.running = true
	f.started = append(f.started, p.Mode)
	return nil
}

func (f *fakeEngine) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.running = false
	f.stops++
	return nil
}

func (f *fakeEngine) Running() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.running }

type fakeKS struct {
	mu            sync.Mutex
	armed         bool
	armErr        error
	cleanErr      error
	blind         bool // the state cannot be read
	arms, disarms int
	cleans        int
}

func (k *fakeKS) Arm() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.armErr != nil {
		return k.armErr
	}
	k.armed = true
	k.arms++
	return nil
}

func (k *fakeKS) Disarm() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.armed = false
	k.disarms++
	return nil
}
func (k *fakeKS) Armed() bool { k.mu.Lock(); defer k.mu.Unlock(); return k.armed && !k.blind }
func (k *fakeKS) RemoveStaleCoreRules() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cleanErr != nil {
		return k.cleanErr
	}
	k.cleans++
	return nil
}

var pbk = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

func link(mode string) string {
	return fmt.Sprintf("vless://123e4567-e89b-12d3-a456-426614174000@vpn.example.org:8443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.example.com&fp=chrome&pbk=%s&sid=ab12&type=tcp#Chapar-%s", pbk, mode)
}

var goodProfiles = link("Iran") + "\n" + link("Tor") + "\n"

type env struct {
	srv    *Server
	eng    *fakeEngine
	ks     *fakeKS
	sock   string
	cancel context.CancelFunc
	done   chan error
	// authorize replaces the peer check; nil allows every peer.
	authorize func(net.Conn) error
}

// option changes the environment before the server starts (changing it later would race with Serve).
type option func(*env, *Config)

func newEnv(t *testing.T, options ...option) *env {
	t.Helper()
	dir, err := os.MkdirTemp("", "ck") // short path: Unix socket paths are limited to about 108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	e := &env{eng: &fakeEngine{}, ks: &fakeKS{}, sock: filepath.Join(dir, "h.sock"), done: make(chan error, 1)}
	cfg := Config{
		SocketPath: e.sock, AllowedHosts: []string{"vpn.example.org"},
		Engine: e.eng, KillSwitch: e.ks, Logger: log.New(io.Discard, "", 0),
	}
	for _, o := range options {
		o(e, &cfg)
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv.authorize = func(net.Conn) error { return nil }
	if e.authorize != nil {
		srv.authorize = e.authorize
	}
	e.srv = srv
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	go func() { e.done <- srv.Serve(ctx) }()
	t.Cleanup(func() { cancel() })
	return e
}

func (e *env) call(t *testing.T, req Request) Response {
	t.Helper()
	r, err := Call(e.sock, req)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestOnlyRootAndTheUserAtTheComputerAreAllowed(t *testing.T) {
	seat := func(uid uint32) (bool, error) {
		if uid == 1002 {
			return true, errors.New("logind is down")
		}
		return uid == 1000, nil
	}
	for uid, want := range map[uint32]bool{0: true, 1000: true, 1001: false, 1002: false} {
		check := peerAuth(func(net.Conn) (uint32, error) { return uid, nil }, seat)
		if got := check(nil) == nil; got != want {
			t.Errorf("uid %d: allowed=%v, want %v", uid, got, want)
		}
	}
	check := peerAuth(func(net.Conn) (uint32, error) { return 0, errors.New("no credentials") }, seat)
	if check(nil) == nil {
		t.Error("a peer without credentials must be refused")
	}
}

func TestThePeerIsIdentifiedByTheKernel(t *testing.T) {
	got := make(chan uint32, 1)
	e := newEnv(t, func(e *env, _ *Config) {
		e.authorize = func(c net.Conn) error {
			uid, err := peerUID(c)
			got <- uid
			return err
		}
	})
	e.call(t, Request{Cmd: "status"})
	if uid := <-got; uid != uint32(os.Getuid()) {
		t.Fatalf("uid %d, want %d", uid, os.Getuid())
	}
}

func TestConnectStatusDisconnect(t *testing.T) {
	e := newEnv(t)
	r := e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles})
	if !r.OK || !r.Connected || r.Mode != "iran" || !r.KillSwitch {
		t.Fatalf("connect: %+v", r)
	}
	r = e.call(t, Request{Cmd: "connect", Mode: "Tor", Profiles: goodProfiles})
	if !r.OK || r.Mode != "tor" || len(e.eng.started) != 2 || e.eng.started[1] != profile.ModeTor {
		t.Fatalf("switch: %+v started=%v", r, e.eng.started)
	}
	if s := e.call(t, Request{Cmd: "status"}); !s.Connected || s.Mode != "tor" || !s.KillSwitch {
		t.Fatalf("status: %+v", s)
	}
	r = e.call(t, Request{Cmd: "disconnect"})
	if !r.OK || r.Connected || r.KillSwitch || e.ks.armed {
		t.Fatalf("disconnect: %+v", r)
	}
	if e.ks.cleans != 0 { // without a crash that table can only belong to another program
		t.Fatalf("core rules removed %d times without a crash", e.ks.cleans)
	}
	if r2 := e.call(t, Request{Cmd: "disconnect"}); !r2.OK {
		t.Fatalf("second disconnect must succeed: %+v", r2)
	}
}

func TestStartFailureKeepsKillSwitchState(t *testing.T) {
	for _, armedBefore := range []bool{true, false} {
		e := newEnv(t, func(e *env, _ *Config) {
			e.ks.armed = armedBefore
			e.eng.failErr = errors.New("boom")
		})
		r := e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles})
		// Armed before the start in any case, and once more at the beginning if it was armed (fresh cgroup rule).
		wantArms := 1
		if armedBefore {
			wantArms = 2
		}
		if r.OK || r.Error == "" || r.KillSwitch != armedBefore || e.ks.armed != armedBefore || e.ks.arms != wantArms {
			t.Fatalf("armedBefore=%v arms=%d: %+v", armedBefore, e.ks.arms, r)
		}
	}
}

func TestTheKillSwitchIsArmedBeforeTheTunnelStarts(t *testing.T) {
	var armed atomic.Bool
	e := newEnv(t, func(e *env, _ *Config) { e.eng.onStart = func() { armed.Store(e.ks.Armed()) } })
	if r := e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles}); !r.OK || !armed.Load() {
		t.Fatalf("armed at start: %v, %+v", armed.Load(), r)
	}
}

func TestDisconnectAfterACrashClearsTheCoreRules(t *testing.T) {
	e := newEnv(t, func(e *env, _ *Config) { e.ks.armed = true }) // armed, but no core runs
	if r := e.call(t, Request{Cmd: "disconnect"}); !r.OK || r.KillSwitch || e.ks.cleans != 1 {
		t.Fatalf("cleans=%d %+v", e.ks.cleans, r)
	}
}

func TestStrangersCannotOccupyTheHelper(t *testing.T) {
	var strangers atomic.Bool
	strangers.Store(true)
	e := newEnv(t, func(e *env, _ *Config) {
		e.authorize = func(net.Conn) error {
			if strangers.Load() {
				return errors.New("no")
			}
			return nil
		}
	})
	for range maxClients { // connect and say nothing
		c, err := net.Dial("unix", e.sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	time.Sleep(time.Second)
	strangers.Store(false)
	if r := e.call(t, Request{Cmd: "status"}); !r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestArmFailureStopsTunnel(t *testing.T) {
	e := newEnv(t, func(e *env, _ *Config) { e.ks.armErr = errors.New("nft failed") })
	r := e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles})
	if r.OK || r.Connected || e.eng.Running() {
		t.Fatalf("tunnel must be stopped when arming fails: %+v", r)
	}
}

func TestBadRequests(t *testing.T) {
	e := newEnv(t)
	bad := []Request{
		{Cmd: "connect", Mode: "mars", Profiles: goodProfiles},
		{Cmd: "connect", Mode: "iran", Profiles: link("Iran")},
		{Cmd: "connect", Mode: "iran", Profiles: "garbage"},
		{Cmd: "explode"},
	}
	for _, req := range bad {
		if r := e.call(t, req); r.OK || r.Error == "" {
			t.Errorf("%+v must fail, got %+v", req, r)
		}
	}
	if len(e.eng.started) != 0 {
		t.Fatal("engine must not start on bad requests")
	}
}

func TestOversizedRequest(t *testing.T) {
	e := newEnv(t)
	c, err := net.Dial("unix", e.sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write(bytes.Repeat([]byte("a"), MaxRequestBytes+500))
	out, _ := io.ReadAll(c)
	if !bytes.Contains(out, []byte("too large")) {
		t.Fatalf("unexpected reply: %s", out)
	}
}

func TestUnauthorized(t *testing.T) {
	e := newEnv(t, func(e *env, _ *Config) { e.authorize = func(net.Conn) error { return errors.New("no") } })
	r := e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles})
	if r.OK || len(e.eng.started) != 0 {
		t.Fatalf("unauthorized peer must be refused: %+v", r)
	}
}

func TestShutdownStopsAndDisarms(t *testing.T) {
	e := newEnv(t)
	e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles})
	e.cancel()
	select {
	case err := <-e.done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
	if e.eng.Running() || e.ks.armed {
		t.Fatal("shutdown must stop the tunnel and disarm")
	}
}

func withBackend(fetch func(ctx context.Context, token string) (string, error)) option {
	return func(_ *env, c *Config) { c.FetchProfiles = fetch }
}

func TestConnectWithASessionFetchesTheProfilesInTheHelper(t *testing.T) {
	var mu sync.Mutex
	var tokens []string
	e := newEnv(t, withBackend(func(_ context.Context, token string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		tokens = append(tokens, token)
		return goodProfiles, nil
	}))
	r := e.call(t, Request{Cmd: "connect", Mode: "iran", Token: "sess-1"})
	mu.Lock()
	defer mu.Unlock()
	if !r.OK || !r.Connected || !r.KillSwitch || len(tokens) != 1 || tokens[0] != "sess-1" {
		t.Fatalf("%+v tokens=%v", r, tokens)
	}
}

func TestABackendRefusalChangesNothingAndKeepsTheCode(t *testing.T) {
	var refuse atomic.Bool
	e := newEnv(t, withBackend(func(context.Context, string) (string, error) {
		if refuse.Load() {
			return "", &api.Error{Status: 403, Code: "over_quota"}
		}
		return goodProfiles, nil
	}))
	e.call(t, Request{Cmd: "connect", Mode: "iran", Token: "s"})
	refuse.Store(true)
	r := e.call(t, Request{Cmd: "connect", Mode: "tor", Token: "s"})
	if r.OK || r.Code != "over_quota" || !r.Connected || r.Mode != "iran" || !r.KillSwitch || len(e.eng.started) != 1 {
		t.Fatalf("a refused switch must leave the running tunnel: %+v started=%v", r, e.eng.started)
	}
}

func TestProfilesFromTheBackendAreCheckedLikeAnyOther(t *testing.T) {
	e := newEnv(t, withBackend(func(context.Context, string) (string, error) {
		return strings.ReplaceAll(goodProfiles, "vpn.example.org", "evil.example"), nil
	}))
	if r := e.call(t, Request{Cmd: "connect", Mode: "iran", Token: "s"}); r.OK || r.Connected {
		t.Fatalf("a profile for another host must be refused: %+v", r)
	}
}

func TestTokenAndProfilesTogetherAreRefused(t *testing.T) {
	e := newEnv(t, withBackend(func(context.Context, string) (string, error) { return goodProfiles, nil }))
	if r := e.call(t, Request{Cmd: "connect", Mode: "iran", Token: "s", Profiles: goodProfiles}); r.OK {
		t.Fatalf("%+v", r)
	}
}

func TestATokenNeedsABackend(t *testing.T) {
	e := newEnv(t)
	if r := e.call(t, Request{Cmd: "connect", Mode: "iran", Token: "s"}); r.OK || r.Connected {
		t.Fatalf("%+v", r)
	}
}

func TestLeftoversOfACrashAreClearedBeforeTheBackendCall(t *testing.T) {
	// Both would block the backend call itself: a kill switch bound to the old cgroup, and redirect rules
	// pointing at the crashed core.
	var arms, cleans atomic.Int32
	var ks *fakeKS
	e := newEnv(t, func(e *env, c *Config) {
		e.ks.armed = true
		ks = e.ks
		c.FetchProfiles = func(context.Context, string) (string, error) {
			arms.Store(int32(ks.arms))
			cleans.Store(int32(ks.cleans))
			return goodProfiles, nil
		}
	})
	if r := e.call(t, Request{Cmd: "connect", Mode: "iran", Token: "s"}); !r.OK {
		t.Fatalf("%+v", r)
	}
	if arms.Load() != 1 || cleans.Load() != 1 {
		t.Fatalf("before the backend call: arms=%d cleans=%d, want 1 and 1", arms.Load(), cleans.Load())
	}
}

func (k *fakeKS) set(f func()) { k.mu.Lock(); defer k.mu.Unlock(); f() }

// Second outside review, 2026-12-25: a failed switch must never open a protected connection.
func TestAFailedSwitchNeverOpensARunningConnection(t *testing.T) {
	e := newEnv(t)
	if r := e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles}); !r.OK {
		t.Fatalf("%+v", r)
	}
	e.ks.set(func() { e.ks.blind, e.ks.armErr = true, errors.New("nft failed") })
	r := e.call(t, Request{Cmd: "connect", Mode: "tor", Profiles: goodProfiles})
	e.ks.set(func() { e.ks.blind = false })
	if r.OK || !e.eng.Running() || !e.ks.Armed() || e.ks.disarms != 0 {
		t.Fatalf("running=%v armed=%v disarms=%d %+v", e.eng.Running(), e.ks.Armed(), e.ks.disarms, r)
	}
}

func TestStatusSetsALostKillSwitchAgain(t *testing.T) {
	e := newEnv(t)
	e.call(t, Request{Cmd: "connect", Mode: "iran", Profiles: goodProfiles})
	e.ks.set(func() { e.ks.armed = false }) // for example "nft flush ruleset"
	if r := e.call(t, Request{Cmd: "status"}); !r.KillSwitch || !e.ks.Armed() {
		t.Fatalf("%+v", r)
	}
	e.ks.set(func() { e.ks.armed, e.ks.armErr = false, errors.New("nft failed") })
	if r := e.call(t, Request{Cmd: "status"}); !r.Connected || r.KillSwitch {
		t.Fatalf("a missing block must be visible: %+v", r)
	}
}

func TestCleaningUpAfterACrashIsRetried(t *testing.T) {
	e := newEnv(t, func(e *env, _ *Config) { e.ks.armed, e.ks.cleanErr = true, errors.New("nft busy") })
	if r := e.call(t, Request{Cmd: "disconnect"}); r.OK {
		t.Fatalf("the leftovers are still there, but: %+v", r)
	}
	e.ks.set(func() { e.ks.cleanErr = nil })
	if r := e.call(t, Request{Cmd: "disconnect"}); !r.OK || r.KillSwitch || e.ks.cleans != 1 {
		t.Fatalf("cleans=%d %+v", e.ks.cleans, r)
	}
}

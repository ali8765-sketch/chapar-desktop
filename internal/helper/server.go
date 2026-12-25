// Package helper is the privileged daemon API, on a Unix socket (Linux) or a named pipe (Windows).
// License: GPL-3.0-or-later.
package helper

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/profile"
)

// Engine is the tunnel runner (satisfied by *engine.Engine).
type Engine interface {
	Start(ctx context.Context, p profile.Profile) error
	Stop() error
	Running() bool
}

// KillSwitch is the firewall guard (satisfied by *killswitch.NFT).
type KillSwitch interface {
	Arm() error
	Disarm() error
	Armed() bool // true also when the state cannot be read
	// RemoveStaleCoreRules deletes routing rules a crashed core left behind; called only while no core runs.
	RemoveStaleCoreRules() error
}

// Config configures a Server.
type Config struct {
	SocketPath   string // Unix socket path, or pipe name on Windows
	AllowedHosts []string
	Engine       Engine
	KillSwitch   KillSwitch
	Logger       *log.Logger
	// FetchProfiles asks the backend for this computer's profiles with a session token (a new key every
	// time). It runs in the helper, whose traffic the kill switch lets through, so Connect works even while
	// the network is blocked. Nil: only connects that carry profiles work.
	FetchProfiles func(ctx context.Context, token string) (string, error)
}

// Server serves the helper API.
type Server struct {
	cfg       Config
	authorize func(net.Conn) error
	mu        sync.Mutex // serializes commands
	mode      string
	leftovers bool // an earlier helper crashed, and what its core left behind is not removed yet
	ln        net.Listener
	wg        sync.WaitGroup
}

// New returns a Server; call Run (or Listen and Serve) to start it.
func New(cfg Config) (*Server, error) {
	if cfg.SocketPath == "" || cfg.Engine == nil || cfg.KillSwitch == nil || len(cfg.AllowedHosts) == 0 {
		return nil, errors.New("helper: incomplete configuration")
	}
	if cfg.Logger == nil {
		cfg.Logger = log.Default()
	}
	return &Server{cfg: cfg}, nil
}

// Run listens and serves until ctx is cancelled, then shuts down.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Listen(); err != nil {
		return err
	}
	return s.Serve(ctx)
}

// maxClients bounds the requests served at once: every local user can reach the socket.
const maxClients = 32

// Serve accepts connections until ctx is cancelled, then stops the tunnel and disarms.
//
// A deliberate stop (systemd stop, package removal or upgrade) disarms, so the machine is not left
// offline with no daemon. A crash never reaches this code, so the table stays and traffic stays blocked;
// Restart=on-failure brings the helper back and "disconnect" clears it.
func (s *Server) Serve(ctx context.Context) error {
	if s.leftovers = s.cfg.KillSwitch.Armed(); s.leftovers {
		s.cfg.Logger.Println("warning: kill switch was already armed at startup (previous crash?); disconnect clears it")
	}
	go func() {
		<-ctx.Done()
		s.ln.Close()
	}()
	slots := make(chan struct{}, maxClients)
	for {
		c, err := s.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			s.wg.Wait()
			return fmt.Errorf("helper: accept: %w", err)
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-slots }()
			s.handle(c)
		}()
	}
	s.wg.Wait()
	return s.shutdown()
}

func (s *Server) shutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	errStop := s.cfg.Engine.Stop()
	errClean := s.removeLeftovers()
	errDisarm := s.cfg.KillSwitch.Disarm()
	s.mode = ""
	removeSocket(s.cfg.SocketPath)
	s.cfg.Logger.Println("shutdown: tunnel stopped, kill switch removed")
	return errors.Join(errStop, errDisarm, errClean)
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	// The request is read first in any case: closing a connection with unread data would reset it, and a
	// refused client would see a broken pipe instead of the reason. A stranger gets little time for it, so
	// that strangers cannot occupy all places (maxClients).
	denied := s.authorize(c)
	patience := 10 * time.Second
	if denied != nil {
		patience = 300 * time.Millisecond
	}
	req, err := readRequest(c, patience)
	if denied != nil {
		s.reply(c, Response{Error: "not authorized", Code: NotAllowed}) // no state for strangers
		return
	}
	if err != nil {
		s.reply(c, s.fail(err))
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	s.reply(c, s.dispatch(req))
}

func (s *Server) reply(c net.Conn, r Response) {
	_ = c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_ = json.NewEncoder(c).Encode(r)
}

func readRequest(c net.Conn, patience time.Duration) (Request, error) {
	var req Request
	_ = c.SetReadDeadline(time.Now().Add(patience))
	r := bufio.NewReader(io.LimitReader(c, MaxRequestBytes+1))
	line, err := r.ReadBytes('\n')
	if len(line) > MaxRequestBytes {
		return req, errors.New("request too large")
	}
	if err != nil && !(errors.Is(err, io.EOF) && len(line) > 0) {
		return req, errors.New("could not read request")
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, errors.New("malformed request")
	}
	return req, nil
}

func (s *Server) dispatch(req Request) Response {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch req.Cmd {
	case "connect":
		return s.connect(req)
	case "disconnect":
		return s.disconnect()
	case "status":
		// Something outside removed the block of a running connection, for example a reload of the firewall.
		if s.cfg.Engine.Running() && !s.cfg.KillSwitch.Armed() {
			if err := s.cfg.KillSwitch.Arm(); err != nil {
				s.cfg.Logger.Println("the kill switch is gone and cannot be set again:", err)
			}
		}
		return s.state(true, "")
	}
	return s.fail(errors.New("unknown command"))
}

// removeLeftovers deletes the routing rules of a crashed core, once, and tries again next time if that fails.
// The core runs inside this process, so only an earlier helper can have crashed with it: its kill switch was
// still armed when this one started. In any other case a table of that name belongs to another program that
// uses the same core, and stays untouched.
func (s *Server) removeLeftovers() error {
	if !s.leftovers {
		return nil
	}
	if err := s.cfg.KillSwitch.RemoveStaleCoreRules(); err != nil {
		return err
	}
	s.leftovers = false
	return nil
}

func (s *Server) connect(req Request) Response {
	var mode profile.Mode
	switch strings.ToLower(req.Mode) {
	case "iran":
		mode = profile.ModeIran
	case "tor":
		mode = profile.ModeTor
	default:
		return s.fail(errors.New(`mode must be "iran" or "tor"`))
	}
	// nft binds the cgroup rule to the cgroup's inode when the table is loaded. After a crash and restart
	// the old table may name a cgroup that no longer exists, which would block the helper itself (its
	// backend call as well as the core), so an armed kill switch is reloaded before anything else.
	armedBefore := s.cfg.KillSwitch.Armed()
	if armedBefore {
		if err := s.cfg.KillSwitch.Arm(); err != nil {
			return s.fail(err)
		}
	}
	// A crashed core's redirect rules would send the backend call to a dead listener (end-to-end test,
	// 2026-12-24).
	if err := s.removeLeftovers(); err != nil {
		return s.fail(err)
	}
	text := req.Profiles
	if req.Token != "" {
		if text != "" {
			return s.fail(errors.New("send a session token or profiles, not both"))
		}
		if s.cfg.FetchProfiles == nil {
			return s.fail(errors.New("this helper has no backend address"))
		}
		// Before anything changes: if the backend refuses, the current tunnel and kill switch stay as they are.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		fetched, err := s.cfg.FetchProfiles(ctx, req.Token)
		cancel()
		if err != nil {
			resp := s.fail(err)
			var backend *api.Error
			if errors.As(err, &backend) {
				resp.Code = backend.Code
			}
			return resp
		}
		text = fetched
	}
	set, err := profile.ParseBoth(text, s.cfg.AllowedHosts)
	if err != nil {
		return s.fail(err)
	}
	p := set.Iran
	if mode == profile.ModeTor {
		p = set.Tor
	}

	// Armed before the tunnel starts, so nothing slips out while it comes up. If the start fails, the kill
	// switch goes back to what it was: armed stays armed (blocked, not exposed), and a first Connect that did
	// not work does not leave the computer offline. Never while a tunnel runs: that would open it.
	if err := s.cfg.KillSwitch.Arm(); err != nil {
		return s.fail(err) // nothing was changed: the block is set in one step or not at all
	}
	undo := func(err error) Response {
		if !armedBefore && !s.cfg.Engine.Running() {
			err = errors.Join(err, s.cfg.KillSwitch.Disarm())
		}
		return s.fail(err)
	}
	if err := s.cfg.Engine.Stop(); err != nil {
		return undo(err)
	}
	s.mode = ""
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.cfg.Engine.Start(ctx, p); err != nil {
		return undo(err)
	}
	// Again: on Windows the permit for the tunnel names the adapter, which exists only now.
	if err := s.cfg.KillSwitch.Arm(); err != nil {
		_ = s.cfg.Engine.Stop()
		return undo(err)
	}
	s.mode = strings.ToLower(string(mode))
	return s.state(true, "")
}

func (s *Server) disconnect() Response {
	if err := s.cfg.Engine.Stop(); err != nil {
		// Stay blocked rather than exposed.
		return s.fail(err)
	}
	s.mode = ""
	// First what a crashed core left behind: it would break the network that Disarm opens again.
	if err := s.removeLeftovers(); err != nil {
		return s.fail(err)
	}
	if err := s.cfg.KillSwitch.Disarm(); err != nil {
		return s.fail(err)
	}
	return s.state(true, "")
}

func (s *Server) fail(err error) Response {
	return s.state(false, err.Error())
}

func (s *Server) state(ok bool, msg string) Response {
	running := s.cfg.Engine.Running()
	mode := ""
	if running {
		mode = s.mode
	}
	return Response{OK: ok, Error: msg, Connected: running, Mode: mode, KillSwitch: s.cfg.KillSwitch.Armed()}
}

package helper

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"
)

// Listen creates the socket. Everybody may open it (0666); who is allowed is decided per connection by
// peerAuth, so the app works right after the installation, without a group and a new login (D-072).
func (s *Server) Listen() error {
	path := s.cfg.SocketPath
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return fmt.Errorf("helper: create socket directory: %w", err)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("helper: remove stale socket: %w", err)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("helper: listen: %w", err)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		ln.Close()
		return fmt.Errorf("helper: chmod socket: %w", err)
	}
	if s.authorize == nil {
		s.authorize = peerAuth(peerUID, hasActiveLocalSession)
	}
	s.ln = ln
	return nil
}

func removeSocket(path string) { _ = os.Remove(path) }

// peerAuth allows root and the user who sits at this computer: a user with an active session on a local
// seat. Remote logins (SSH) and background accounts are refused.
func peerAuth(uidOf func(net.Conn) (uint32, error), atSeat func(uid uint32) (bool, error)) func(net.Conn) error {
	return func(c net.Conn) error {
		uid, err := uidOf(c)
		if err != nil {
			return err
		}
		if uid == 0 {
			return nil
		}
		ok, err := atSeat(uid)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("peer has no active local session")
		}
		return nil
	}
}

// peerUID asks the kernel who opened the connection (SO_PEERCRED); the peer cannot forge it.
func peerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}

// login1Session is one row of org.freedesktop.login1.Manager.ListSessions.
type login1Session struct {
	ID   string
	UID  uint32
	User string
	Seat string
	Path dbus.ObjectPath
}

// hasActiveLocalSession asks systemd-logind.
func hasActiveLocalSession(uid uint32) (bool, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return false, fmt.Errorf("logind: %w", err)
	}
	defer conn.Close()
	var sessions []login1Session
	if err := conn.Object("org.freedesktop.login1", "/org/freedesktop/login1").
		Call("org.freedesktop.login1.Manager.ListSessions", 0).Store(&sessions); err != nil {
		return false, fmt.Errorf("logind: %w", err)
	}
	for _, s := range sessions {
		if s.UID != uid || s.Seat == "" {
			continue
		}
		obj := conn.Object("org.freedesktop.login1", s.Path)
		active, err := obj.GetProperty("org.freedesktop.login1.Session.Active")
		if err != nil {
			continue // the session ended meanwhile
		}
		remote, err := obj.GetProperty("org.freedesktop.login1.Session.Remote")
		if err != nil {
			continue
		}
		if active.Value() == true && remote.Value() == false {
			return true, nil
		}
	}
	return false, nil
}

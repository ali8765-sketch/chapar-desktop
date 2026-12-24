// Package session keeps the backend session token of the signed-in account on disk, readable only by the
// user (D-070). License: GPL-3.0-or-later.
//
// The token is the account's credential on this computer: it is stored in a 0600 file in a 0700 directory
// under the user's config directory and never logged. Nothing else about the account is stored (D-028).
package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

const fileName = "session.json"

// ErrNone means nobody is signed in on this computer.
var ErrNone = errors.New("not signed in")

// Session is the stored sign-in.
type Session struct {
	Token    string `json:"token"`
	Nickname string `json:"nickname"`
}

// Store reads and writes the session file in Dir.
type Store struct{ Dir string }

// Default is the store in the user's config directory (~/.config/chapar, %AppData%\Chapar).
func Default() (Store, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return Store{}, err
	}
	return Store{Dir: filepath.Join(base, "chapar")}, nil
}

func (s Store) path() string { return filepath.Join(s.Dir, fileName) }

// Load returns the session, or ErrNone.
func (s Store) Load() (Session, error) {
	var sess Session
	data, err := os.ReadFile(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return sess, ErrNone
	}
	if err != nil {
		return sess, err
	}
	if err := json.Unmarshal(data, &sess); err != nil || sess.Token == "" {
		return Session{}, ErrNone // a damaged file means signing in again, never a crash
	}
	return sess, nil
}

// Save replaces the session atomically.
func (s Store) Save(sess Session) error {
	if sess.Token == "" {
		return errors.New("session: empty token")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(s.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Dir, ".session-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op after the rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path()); err != nil {
		return fmt.Errorf("session: %w", err)
	}
	return nil
}

// Delete removes the session; removing a missing one is not an error.
func (s Store) Delete() error {
	err := os.Remove(s.path())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

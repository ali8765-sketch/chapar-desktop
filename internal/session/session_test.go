package session

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSaveLoadDelete(t *testing.T) {
	s := Store{Dir: filepath.Join(t.TempDir(), "chapar")}
	if _, err := s.Load(); !errors.Is(err, ErrNone) {
		t.Fatalf("empty store: %v", err)
	}
	if err := s.Save(Session{Token: "tok", Nickname: "sun_1"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got.Token != "tok" || got.Nickname != "sun_1" {
		t.Fatalf("%+v %v", got, err)
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{s.Dir: 0o700, s.path(): 0o600} {
			st, err := os.Stat(path)
			if err != nil || st.Mode().Perm() != want {
				t.Errorf("%s: mode %v, want %o (%v)", path, st.Mode().Perm(), want, err)
			}
		}
	}
	if err := s.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNone) {
		t.Fatalf("after delete: %v", err)
	}
	if err := s.Delete(); err != nil {
		t.Fatalf("second delete: %v", err)
	}
}

func TestADamagedFileMeansSignedOut(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	if err := os.WriteFile(s.path(), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(); !errors.Is(err, ErrNone) {
		t.Fatalf("got %v", err)
	}
}

func TestAnEmptyTokenIsNotSaved(t *testing.T) {
	if err := (Store{Dir: t.TempDir()}).Save(Session{}); err == nil {
		t.Fatal("expected an error")
	}
}

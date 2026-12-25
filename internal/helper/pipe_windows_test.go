package helper

import (
	"context"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/chapar-vpn/desktop/internal/profile"
)

type idleEngine struct{}

func (idleEngine) Start(context.Context, profile.Profile) error { return nil }
func (idleEngine) Stop() error                                  { return nil }
func (idleEngine) Running() bool                                { return false }

type idleSwitch struct{}

func (idleSwitch) Arm() error                  { return nil }
func (idleSwitch) Disarm() error               { return nil }
func (idleSwitch) Armed() bool                 { return false }
func (idleSwitch) RemoveStaleCoreRules() error { return nil }

func TestPipe(t *testing.T) {
	const pipe = `\\.\pipe\ChaparHelperTest`
	srv, err := New(Config{
		SocketPath: pipe, AllowedHosts: []string{"vpn.example.com"},
		Engine: idleEngine{}, KillSwitch: idleSwitch{}, Logger: log.New(io.Discard, "", 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	if second, err := winio.ListenPipe(pipe, nil); err == nil {
		second.Close()
		t.Error("a second program could take the same pipe name")
	}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	for range 3 {
		if resp, err := Call(pipe, Request{Cmd: "status"}); err != nil || !resp.OK {
			t.Fatalf("status: %+v, %v", resp, err)
		}
	}
	stop()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper does not stop")
	}
}

// Any program can create a pipe with our name while the service is down. The window must not send it the
// session token.
func TestImpostorIsRefused(t *testing.T) {
	ln, err := winio.ListenPipe(DefaultSocket, nil)
	if err != nil {
		t.Skip("the real service is running:", err)
	}
	defer ln.Close()
	got := make(chan int, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		n, _ := c.Read(make([]byte, 100))
		got <- n
	}()
	if _, err := Call(DefaultSocket, Request{Cmd: "connect", Token: "secret"}); err == nil {
		t.Fatal("the impostor was trusted")
	}
	select {
	case n := <-got:
		if n > 0 {
			t.Fatal("the impostor received data")
		}
	case <-time.After(3 * time.Second):
	}
}

// FILE_APPEND_DATA is FILE_CREATE_PIPE_INSTANCE on a pipe: with it a user could answer other users' windows.
// The setup test in GitHub Actions tries to create one as a normal user against the installed service.
func TestUsersMayNotCreatePipeInstances(t *testing.T) {
	if clientAccess&windows.FILE_APPEND_DATA != 0 || clientAccess&(windows.GENERIC_WRITE|windows.GENERIC_ALL) != 0 {
		t.Fatalf("%#x includes the right to create instances", clientAccess)
	}
	if !strings.Contains(pipeSDDL, "(A;;0x12019b;;;IU)") {
		t.Fatalf("access list: %s", pipeSDDL)
	}
}

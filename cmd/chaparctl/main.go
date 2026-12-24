// Command chaparctl is the command-line client: Google sign-in, Connect and Disconnect through the
// helper. The window does the same. License: GPL-3.0-or-later.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/auth"
	"github.com/chapar-vpn/desktop/internal/buildinfo"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/session"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	sub := os.Args[1]
	fs := flag.NewFlagSet(sub, flag.ExitOnError)
	socket := fs.String("socket", helper.DefaultSocket, "helper socket")
	switch sub {
	case "signin":
		nickname := fs.String("nickname", "", "nickname for a new account (3-20 letters, digits or _)")
		_ = fs.Parse(os.Args[2:])
		signIn(*nickname)
		return
	case "signout":
		_ = fs.Parse(os.Args[2:])
		signOut(*socket)
		return
	case "connect":
		mode := fs.String("mode", "iran", "iran or tor")
		file := fs.String("profiles", "", "development only: a file with the two profile lines instead of the session")
		_ = fs.Parse(os.Args[2:])
		req := helper.Request{Cmd: "connect", Mode: *mode}
		if *file != "" {
			data, err := os.ReadFile(*file)
			if err != nil {
				fail(err)
			}
			req.Profiles = string(data)
		} else {
			req.Token = mustSession().Token
		}
		call(*socket, req)
	case "disconnect", "status":
		_ = fs.Parse(os.Args[2:])
		call(*socket, helper.Request{Cmd: sub})
	default:
		usage()
	}
}

func signIn(nickname string) {
	backend := mustBackend()
	store := mustStore()
	idToken, err := auth.Client{ID: buildinfo.GoogleClientID, Secret: buildinfo.GoogleClientSecret}.SignIn(context.Background())
	if err != nil {
		fail(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s, err := backend.SignIn(ctx, idToken, nickname)
	switch {
	case api.IsCode(err, api.NicknameRequired):
		fail(errors.New("this Google account has no Chapar account yet: run again with -nickname NAME"))
	case api.IsCode(err, api.GmailOnly):
		fail(errors.New("only a verified @gmail.com account can sign in"))
	case err != nil:
		fail(err)
	}
	if err := store.Save(session.Session{Token: s.Token, Nickname: s.Nickname}); err != nil {
		fail(err)
	}
	fmt.Printf("signed in as %s\n", s.Nickname)
}

// signOut disconnects first, so the network is not left blocked by a tunnel whose key is retired.
func signOut(socket string) {
	store := mustStore()
	sess, err := store.Load()
	if errors.Is(err, session.ErrNone) {
		fmt.Println("not signed in")
		return
	}
	if err != nil {
		fail(err)
	}
	if resp, err := helper.Call(socket, helper.Request{Cmd: "disconnect"}); err != nil || !resp.OK {
		fmt.Fprintln(os.Stderr, "warning: could not disconnect first:", err, resp.Error)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := mustBackend().SignOut(ctx, sess.Token); err != nil && !api.IsCode(err, api.SignedOut) {
		fmt.Fprintln(os.Stderr, "warning: the backend did not confirm the sign-out:", err)
	}
	if err := store.Delete(); err != nil {
		fail(err)
	}
	fmt.Println("signed out")
}

func call(socket string, req helper.Request) {
	resp, err := helper.Call(socket, req)
	if err != nil {
		fail(err)
	}
	if resp.Code == api.SignedOut {
		_ = mustStore().Delete() // the backend ended the session (account deleted or signed out elsewhere)
	}
	out, _ := json.Marshal(resp)
	fmt.Println(string(out))
	if !resp.OK {
		os.Exit(1)
	}
}

func mustBackend() *api.Client {
	c, err := api.New(buildinfo.APIBase, nil, nil)
	if err != nil {
		fail(errors.New("no backend address compiled in (build with packaging/build.sh)"))
	}
	return c
}

func mustStore() session.Store {
	s, err := session.Default()
	if err != nil {
		fail(err)
	}
	return s
}

func mustSession() session.Session {
	s, err := mustStore().Load()
	if errors.Is(err, session.ErrNone) {
		fail(errors.New("not signed in: run chaparctl signin first"))
	}
	if err != nil {
		fail(err)
	}
	return s
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "chaparctl:", err)
	os.Exit(1)
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  chaparctl signin [-nickname NAME]
  chaparctl connect [-mode iran|tor]      (connects with the signed-in account)
  chaparctl disconnect | status
  chaparctl signout
  common flag: -socket PATH`)
	os.Exit(2)
}

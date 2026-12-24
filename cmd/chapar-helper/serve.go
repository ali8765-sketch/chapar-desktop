//go:build linux || windows

// Command chapar-helper is the privileged daemon. License: GPL-3.0-or-later.
package main

import (
	"context"
	"errors"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/buildinfo"
	"github.com/chapar-vpn/desktop/internal/engine"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/killswitch"
)

// serve runs the helper until ctx ends.
func serve(ctx context.Context, socket string) error {
	hosts := buildinfo.Hosts()
	if len(hosts) == 0 || buildinfo.APIBase == "" {
		return errors.New("no server names compiled in (build with packaging/build.sh)")
	}
	ks, err := killswitch.New(engine.TunName)
	if err != nil {
		return err
	}
	eng := &engine.Engine{}
	backend, err := api.New(buildinfo.APIBase, engine.ResolveIPv4, eng.DialDirect)
	if err != nil {
		return err
	}
	srv, err := helper.New(helper.Config{
		SocketPath: socket, AllowedHosts: hosts,
		Engine: eng, KillSwitch: ks, FetchProfiles: backend.Connect,
	})
	if err != nil {
		return err
	}
	return srv.Run(ctx)
}

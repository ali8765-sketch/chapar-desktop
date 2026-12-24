package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/chapar-vpn/desktop/internal/buildinfo"
	"github.com/chapar-vpn/desktop/internal/engine"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/killswitch"
	"github.com/chapar-vpn/desktop/internal/winsvc"
)

func main() {
	install := flag.Bool("install", false, "register and start the service (the installer calls this)")
	uninstall := flag.Bool("uninstall", false, "stop and remove the service and the kill switch")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	var err error
	switch {
	case *version:
		fmt.Println(buildinfo.Version)
	case *install:
		var exe string
		if exe, err = os.Executable(); err == nil {
			err = winsvc.Install(helper.ServiceName, "Chapar", "Runs the Chapar VPN connection and blocks traffic outside it.", exe)
		}
	case *uninstall:
		// The filters go last and in any case: an uninstalled app must not leave the computer offline.
		err = errors.Join(winsvc.Uninstall(helper.ServiceName), disarm())
	default:
		err = winsvc.Run(helper.ServiceName, func(ctx context.Context) error { return serve(ctx, helper.DefaultSocket) })
	}
	if err != nil {
		log.Fatal(err)
	}
}

func disarm() error {
	ks, err := killswitch.New(engine.TunName)
	if err != nil {
		return err
	}
	return ks.Disarm()
}

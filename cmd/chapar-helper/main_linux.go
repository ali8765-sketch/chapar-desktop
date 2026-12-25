package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/chapar-vpn/desktop/internal/buildinfo"
	"github.com/chapar-vpn/desktop/internal/engine"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/killswitch"
)

func main() {
	socket := flag.String("socket", helper.DefaultSocket, "Unix socket path")
	disarm := flag.Bool("disarm", false, "remove the kill switch and leftover core rules (package removal)")
	version := flag.Bool("version", false, "print the version")
	flag.Parse()
	if *version {
		fmt.Println(buildinfo.Version)
		return
	}
	if os.Geteuid() != 0 {
		log.Fatal("chapar-helper must run as root")
	}
	if *disarm {
		ks, err := killswitch.New(engine.TunName)
		if err == nil && ks.Armed() { // else nothing of ours is left
			err = errors.Join(ks.Disarm(), ks.RemoveStaleCoreRules())
		}
		if err != nil {
			log.Fatal(err)
		}
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := serve(ctx, *socket); err != nil {
		log.Fatal(err)
	}
}

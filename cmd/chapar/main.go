//go:build linux || windows

// Command chapar is the window. It runs as the normal user; the tunnel is the helper's job, so closing the
// window does not disconnect. License: GPL-3.0-or-later.
package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"os"
	goruntime "runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/linux"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/chapar-vpn/desktop/internal/api"
	"github.com/chapar-vpn/desktop/internal/auth"
	"github.com/chapar-vpn/desktop/internal/buildinfo"
	"github.com/chapar-vpn/desktop/internal/helper"
	"github.com/chapar-vpn/desktop/internal/session"
	"github.com/chapar-vpn/desktop/internal/ui"
)

//go:embed frontend
var frontend embed.FS

//go:embed icon/chapar.png
var icon []byte

func main() {
	if goruntime.GOOS == "linux" && os.Getenv("WEBKIT_DISABLE_DMABUF_RENDERER") == "" {
		os.Setenv("WEBKIT_DISABLE_DMABUF_RENDERER", "1") // avoids an empty window with some graphics drivers
	}
	backend, err := api.New(buildinfo.APIBase, nil, nil)
	if err != nil {
		log.Fatal("no backend address compiled in (build with packaging/build.sh)")
	}
	store, err := session.Default()
	if err != nil {
		log.Fatal(err)
	}
	page, err := fs.Sub(frontend, "frontend")
	if err != nil {
		log.Fatal(err)
	}
	app := ui.New(ui.Config{
		Store:   store,
		Backend: backend,
		Google:  auth.Client{ID: buildinfo.GoogleClientID, Secret: buildinfo.GoogleClientSecret}.SignIn,
		Helper:  func(r helper.Request) (helper.Response, error) { return helper.Call(helper.DefaultSocket, r) },
		Open:    auth.OpenBrowser,
		Version: buildinfo.Version,
		Repo:    buildinfo.Repo,
	})
	var window context.Context
	err = wails.Run(&options.App{
		Title: "Chapar", Width: 400, Height: 660, DisableResize: true,
		BackgroundColour: options.NewRGB(0xF8, 0xF5, 0xF0),
		AssetServer:      &assetserver.Options{Assets: page},
		Bind:             []interface{}{app},
		OnStartup:        func(ctx context.Context) { window = ctx },
		OnShutdown:       func(context.Context) { app.CancelSignIn() },
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "io.github.chapar-vpn.desktop",
			OnSecondInstanceLaunch: func(options.SecondInstanceData) {
				if window != nil {
					runtime.WindowUnminimise(window)
					runtime.WindowShow(window)
				}
			},
		},
		Linux:   &linux.Options{Icon: icon, ProgramName: "chapar", WebviewGpuPolicy: linux.WebviewGpuPolicyNever},
		Windows: &windows.Options{Theme: windows.SystemDefault},
	})
	if err != nil {
		log.Fatal(err)
	}
}

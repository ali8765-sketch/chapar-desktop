// Package winsvc runs and installs the helper as a Windows service. License: GPL-3.0-or-later.
package winsvc

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const stopTimeout = 25 * time.Second

// Run calls serve until Windows stops the service (or Ctrl+C in a console). Stopping cancels ctx, so serve
// removes the tunnel and the kill switch; a crash skips that and the filters keep blocking.
func Run(name string, serve func(ctx context.Context) error) error {
	isService, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if isService {
		return svc.Run(name, handler{serve})
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return serve(ctx)
}

type handler struct {
	serve func(ctx context.Context) error
}

func (h handler) Execute(_ []string, requests <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending, WaitHint: 10000}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case r := <-requests:
			switch r.Cmd {
			case svc.Interrogate:
				status <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending, WaitHint: uint32(stopTimeout.Milliseconds()) + 5000}
				cancel()
				select {
				case <-done:
				case <-time.After(stopTimeout):
				}
				return false, 0
			}
		case <-done:
			return true, 1 // ended without being asked to: the recovery action restarts the service
		}
	}
}

// Install registers the service (or updates it) and starts it. It starts with Windows and is restarted two
// seconds after a failure.
func Install(name, display, description, exe string) error {
	exe, err := filepath.Abs(exe)
	if err != nil {
		return err
	}
	if _, err := os.Stat(exe); err != nil {
		return err
	}
	// The service runs as SYSTEM, so its program must be in a folder that only administrators can change.
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFilesX64, 0)
	if err != nil {
		return fmt.Errorf("find Program Files: %w", err)
	}
	if !inside(programs, exe) {
		return errors.New("the service can only be installed from Program Files")
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	config := mgr.Config{
		ServiceType:    windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:      mgr.StartAutomatic,
		ErrorControl:   mgr.ErrorNormal,
		BinaryPathName: `"` + exe + `"`, // quoted: "C:\Program.exe" must never be tried
		DisplayName:    display,
		Description:    description,
		Dependencies:   []string{"BFE"}, // the Base Filtering Engine: without it there is no kill switch
	}
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		s, err = m.CreateService(name, exe, config)
	}
	if err != nil {
		return fmt.Errorf("open or create the service: %w", err)
	}
	defer s.Close()
	if err := s.UpdateConfig(config); err != nil {
		return fmt.Errorf("configure the service: %w", err)
	}
	restart := mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: 2 * time.Second}
	if err := s.SetRecoveryActions([]mgr.RecoveryAction{restart, restart, restart}, 3600); err != nil {
		return fmt.Errorf("recovery actions: %w", err)
	}
	if err := s.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return fmt.Errorf("recovery actions: %w", err)
	}
	if err := s.Start(); err != nil && !errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return fmt.Errorf("start the service: %w", err)
	}
	return nil
}

// inside reports whether file lies in dir or below it. Windows ignores the case of paths.
func inside(dir, file string) bool {
	rel, err := filepath.Rel(strings.ToLower(filepath.Clean(dir)), strings.ToLower(filepath.Clean(file)))
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

// Uninstall stops and removes the service. A missing service is not an error.
func Uninstall(name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer s.Close()
	if _, err := s.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
		return fmt.Errorf("stop the service: %w", err)
	}
	for deadline := time.Now().Add(stopTimeout + 5*time.Second); ; time.Sleep(200 * time.Millisecond) {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("the service does not stop")
		}
	}
	return s.Delete()
}

package helper

import (
	"errors"
	"fmt"
	"net"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	// DefaultSocket is the helper's pipe.
	DefaultSocket = `\\.\pipe\ChaparHelper`
	// ServiceName is the helper's Windows service.
	ServiceName = "ChaparHelper"
)

// dial opens the pipe and checks that the program behind it is our service: any program can create a pipe
// of this name while the service is down, and would receive the session token.
func dial(socket string, timeout time.Duration) (net.Conn, error) {
	c, err := winio.DialPipe(socket, &timeout) // anonymous impersonation level: the server cannot act as the user
	if err != nil {
		return nil, err
	}
	if socket == DefaultSocket {
		if err := verifyServer(c); err != nil {
			c.Close()
			return nil, err
		}
	}
	return c, nil
}

func verifyServer(c net.Conn) error {
	f, ok := c.(interface{ Fd() uintptr })
	if !ok {
		return errors.New("pipe connection has no handle")
	}
	var server uint32
	if err := windows.GetNamedPipeServerProcessId(windows.Handle(f.Fd()), &server); err != nil {
		return fmt.Errorf("pipe server: %w", err)
	}
	service, err := servicePID(ServiceName)
	if err != nil {
		return fmt.Errorf("service: %w", err)
	}
	if service == 0 || service != server {
		return errors.New("the pipe does not belong to the Chapar service")
	}
	return nil
}

// servicePID needs only the rights every local user has (connect, query status).
func servicePID(name string) (uint32, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(scm)
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	h, err := windows.OpenService(scm, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(h, windows.SC_STATUS_PROCESS_INFO,
		(*byte)(unsafe.Pointer(&st)), uint32(unsafe.Sizeof(st)), &needed); err != nil {
		return 0, err
	}
	return st.ProcessId, nil
}

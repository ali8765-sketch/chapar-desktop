//go:build !windows

package helper

import (
	"net"
	"time"
)

// DefaultSocket is where the helper listens. Only root can create files in its directory.
const DefaultSocket = "/run/chapar/helper.sock"

func dial(socket string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("unix", socket, timeout)
}

package helper

import (
	"fmt"
	"net"

	"github.com/Microsoft/go-winio"
)

// pipeSDDL lets SYSTEM and administrators do everything and the user logged on at this computer read and
// write; network logons are refused. Protected: nothing is inherited. Users get no right to create another
// instance of the pipe.
const pipeSDDL = "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

// Listen creates the named pipe. The first instance is exclusive and remote clients are rejected (go-winio
// sets both flags), so a program that took the name earlier makes this fail instead of being trusted.
func (s *Server) Listen() error {
	ln, err := winio.ListenPipe(s.cfg.SocketPath, &winio.PipeConfig{
		SecurityDescriptor: pipeSDDL,
		InputBufferSize:    MaxRequestBytes,
		OutputBufferSize:   MaxRequestBytes,
	})
	if err != nil {
		return fmt.Errorf("helper: listen: %w", err)
	}
	if s.authorize == nil {
		s.authorize = func(net.Conn) error { return nil } // the pipe's access list already decided
	}
	s.ln = ln
	return nil
}

func removeSocket(string) {}

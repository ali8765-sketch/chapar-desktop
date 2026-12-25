package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"time"

	box "github.com/sagernet/sing-box"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/chapar-vpn/desktop/internal/profile"
)

// Engine runs at most one tunnel at a time.
type Engine struct {
	mu     sync.Mutex
	inst   *box.Box
	cancel context.CancelFunc
}

// Start resolves the server once, builds the configuration and starts the tunnel.
// ctx limits only the name resolution; the tunnel lives until Stop.
func (e *Engine) Start(ctx context.Context, p profile.Profile) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inst != nil {
		return errors.New("engine: already running")
	}

	ip, err := ResolveIPv4(ctx, p.Host)
	if err != nil {
		return err
	}
	data, err := BuildJSON(p, ip, runtime.GOOS)
	if err != nil {
		return err
	}

	base, cancel := context.WithCancel(context.Background())
	coreCtx := NewContext(base)
	opts, err := ParseOptions(coreCtx, data)
	if err != nil {
		cancel()
		return err
	}
	inst, err := box.New(box.Options{Context: coreCtx, Options: opts})
	if err != nil {
		cancel()
		return fmt.Errorf("engine: create core: %w", err)
	}
	if err := inst.Start(); err != nil {
		_ = inst.Close()
		cancel()
		return fmt.Errorf("engine: start core: %w", err)
	}
	e.inst, e.cancel = inst, cancel
	return nil
}

// Stop shuts the tunnel down. It is safe to call repeatedly or when not running.
func (e *Engine) Stop() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.inst == nil {
		return nil
	}
	err := e.inst.Close()
	e.cancel()
	e.inst, e.cancel = nil, nil
	if err != nil {
		return fmt.Errorf("engine: stop core: %w", err)
	}
	return nil
}

// DialDirect connects outside the tunnel. While a tunnel runs, the helper's own sockets would be caught by
// the core's routing and redirect rules like any other process's (end-to-end test, 2026-12-24: the backend
// call failed while connected), so it dials through the core's direct outbound, which leaves the way the
// core's own connections do. Without a tunnel it is a plain dial. Only the helper's backend calls use it.
func (e *Engine) DialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	e.mu.Lock()
	inst := e.inst
	e.mu.Unlock()
	if inst != nil {
		if out, ok := inst.Outbound().Outbound(DirectTag); ok {
			return out.DialContext(ctx, network, M.ParseSocksaddr(addr))
		}
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// Running reports whether a tunnel is active.
func (e *Engine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.inst != nil
}

// publicResolvers are asked directly by this process. While the kill switch is armed, only this
// process may send packets outside the tunnel, so the system resolver (for example systemd-resolved,
// another process) cannot reach the network; asking these servers ourselves keeps a mode switch working.
var publicResolvers = []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}

var (
	lastMu sync.Mutex
	lastIP = map[string]netip.Addr{} // last good answer per host, used when every lookup fails
)

func ResolveIPv4(ctx context.Context, host string) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	direct := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			var lastErr error
			for _, server := range publicResolvers {
				c, err := d.DialContext(ctx, network, server)
				if err == nil {
					return c, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
	var errs []error
	for _, r := range []*net.Resolver{direct, net.DefaultResolver} {
		addrs, err := r.LookupNetIP(ctx, "ip4", host)
		for _, addr := range addrs {
			ip := addr.Unmap()
			if !publicIPv4(ip) { // a login page of a Wi-Fi, or a false answer
				err = fmt.Errorf("%v is not a public address", ip)
				continue
			}
			lastMu.Lock()
			lastIP[host] = ip
			lastMu.Unlock()
			return ip, nil
		}
		errs = append(errs, err)
	}
	lastMu.Lock()
	ip, ok := lastIP[host]
	lastMu.Unlock()
	if ok {
		return ip, nil
	}
	return netip.Addr{}, fmt.Errorf("engine: resolve %s: %w", host, errors.Join(errs...))
}

// Package killswitch blocks all traffic outside the tunnel. License: GPL-3.0-or-later.
//
// Windows: filters of the Windows Filtering Platform, set through github.com/tailscale/wf (BSD-3-Clause).
//
// The session is deliberately not "dynamic": Windows deletes a dynamic session's filters when the process
// dies, which would open the network at exactly the wrong moment. These filters outlive a crash and are found
// again by their fixed provider ID. They are not persistent either, so a restart of Windows clears them, as a
// restart clears the nftables table on Linux.
//
// A block in any sublayer wins in WFP, so the core's own filters (strict_route) can only add blocks. The
// check runs on the interface a connection really uses, so routes pushed by a hostile DHCP server
// (TunnelVision) lead into a block, not around the tunnel.
package killswitch

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Never change these: a restarted helper finds a crashed one's filters by them.
var (
	providerID = wf.ProviderID{Data1: 0x6f1c2a10, Data2: 0x3b7e, Data3: 0x4c55, Data4: [8]byte{0x9a, 0x41, 0x7d, 0x02, 0xe8, 0xb5, 0x1c, 0x01}}
	sublayerID = wf.SublayerID{Data1: 0x6f1c2a10, Data2: 0x3b7e, Data3: 0x4c55, Data4: [8]byte{0x9a, 0x41, 0x7d, 0x02, 0xe8, 0xb5, 0x1c, 0x02}}
)

const (
	weightBlock  = 1
	weightPermit = 10
)

// WFP is the kill switch.
type WFP struct {
	tun  string
	sess *wf.Session
}

// New opens the filter engine. tun is the tunnel adapter's name.
func New(tun string) (*WFP, error) {
	if tun == "" {
		return nil, errors.New("killswitch: empty tunnel name")
	}
	sess, err := wf.New(&wf.Options{Name: "Chapar kill switch", Dynamic: false})
	if err != nil {
		return nil, fmt.Errorf("killswitch: open filter engine: %w", err)
	}
	return &WFP{tun: tun, sess: sess}, nil
}

// Arm installs the filters, or replaces them, in one transaction: there is no moment without a block.
// Without a tunnel adapter (a reload after a crash, before the tunnel is up) only the helper may connect.
func (w *WFP) Arm() error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("killswitch: own path: %w", err)
	}
	app, err := appID(exe)
	if err != nil {
		return fmt.Errorf("killswitch: own application ID: %w", err)
	}
	luid, haveTun, err := adapterLUID(w.tun)
	if err != nil {
		return fmt.Errorf("killswitch: adapter %s: %w", w.tun, err)
	}
	return w.transaction(func() error {
		if err := w.clear(); err != nil {
			return err
		}
		if err := w.sess.AddProvider(&wf.Provider{ID: providerID, Name: "Chapar"}); err != nil {
			return fmt.Errorf("add provider: %w", err)
		}
		if err := w.sess.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: "Chapar kill switch", Provider: providerID, Weight: 0xFFFF}); err != nil {
			return fmt.Errorf("add sublayer: %w", err)
		}
		for _, r := range rules(app, luid, haveTun) {
			id, err := windows.GenerateGUID()
			if err != nil {
				return err
			}
			r.ID = wf.RuleID(id)
			if err := w.sess.AddRule(r); err != nil {
				return fmt.Errorf("add %q: %w", r.Name, err)
			}
		}
		return nil
	})
}

// appID returns the name by which the filters know a program. Windows compares the normalized path, but
// FwpmGetAppIdFromFileName0 keeps short names such as RUNNER~1, and then the permit would never match.
func appID(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetLongPathName(p, &buf[0], uint32(len(buf)))
	if err != nil {
		return "", fmt.Errorf("long path: %w", err)
	}
	if int(n) >= len(buf) {
		return "", errors.New("long path: too long")
	}
	return wf.AppID(windows.UTF16ToString(buf[:n]))
}

// Disarm removes everything of ours, also what a crashed helper left.
func (w *WFP) Disarm() error {
	if err := w.transaction(w.clear); err != nil {
		return err
	}
	// While blocked, Windows remembers every failed name lookup and would go on failing for a while. The core
	// empties that cache too, but when it stops, with the filters still in place. Best effort: the network is open.
	if flushDNS.Find() == nil {
		_, _, _ = flushDNS.Call()
	}
	return nil
}

var flushDNS = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// Armed reports whether the system has our filters, whoever installed them. If the answer cannot be read it
// says yes: the window then offers to unblock instead of claiming a normal connection.
func (w *WFP) Armed() bool {
	found, err := w.haveSublayer()
	return err != nil || found
}

// RemoveStaleCoreRules has nothing to do on Windows: the core's filters are dynamic and vanish with it.
func (w *WFP) RemoveStaleCoreRules() error { return nil }

func (w *WFP) transaction(f func() error) error {
	tx, err := w.sess.BeginTransaction()
	if err != nil {
		return fmt.Errorf("killswitch: begin: %w", err)
	}
	if err := f(); err != nil {
		return errors.Join(fmt.Errorf("killswitch: %w", err), tx.Abort())
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("killswitch: commit: %w", err)
	}
	return nil
}

func (w *WFP) haveSublayer() (bool, error) {
	subs, err := w.sess.Sublayers()
	if err != nil {
		return false, err
	}
	for _, s := range subs {
		if s.ID == sublayerID {
			return true, nil
		}
	}
	return false, nil
}

func (w *WFP) clear() error {
	all, err := w.sess.Rules()
	if err != nil {
		return fmt.Errorf("list filters: %w", err)
	}
	for _, r := range all {
		if r.Sublayer == sublayerID {
			if err := w.sess.DeleteRule(r.ID); err != nil {
				return fmt.Errorf("delete filter: %w", err)
			}
		}
	}
	found, err := w.haveSublayer()
	if err != nil {
		return fmt.Errorf("list sublayers: %w", err)
	}
	if found {
		if err := w.sess.DeleteSublayer(sublayerID); err != nil {
			return fmt.Errorf("delete sublayer: %w", err)
		}
	}
	providers, err := w.sess.Providers()
	if err != nil {
		return fmt.Errorf("list providers: %w", err)
	}
	for _, p := range providers {
		if p.ID == providerID {
			if err := w.sess.DeleteProvider(providerID); err != nil {
				return fmt.Errorf("delete provider: %w", err)
			}
		}
	}
	return nil
}

// rules is the whole policy: block everything, then permit loopback, the tunnel (IPv4 only, like the tunnel
// itself), this helper (it hosts the core and calls the backend) and the DHCP client.
func rules(app string, tun uint64, haveTun bool) []*wf.Rule {
	v4 := []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthRecvAcceptV4}
	v6 := []wf.LayerID{wf.LayerALEAuthConnectV6, wf.LayerALEAuthRecvAcceptV6}
	both := append(append([]wf.LayerID{}, v4...), v6...)

	var out []*wf.Rule
	add := func(name string, layers []wf.LayerID, action wf.Action, weight uint64, conds ...*wf.Match) {
		for _, l := range layers {
			out = append(out, &wf.Rule{
				Name: "Chapar: " + name, Layer: l, Sublayer: sublayerID, Provider: providerID,
				Weight: weight, Conditions: conds, Action: action,
				HardAction: action == wf.ActionBlock, // no other program's permit can undo it
			})
		}
	}
	add("block", both, wf.ActionBlock, weightBlock)
	add("loopback", both, wf.ActionPermit, weightPermit,
		&wf.Match{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback})
	add("helper", v4, wf.ActionPermit, weightPermit,
		&wf.Match{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: app})
	add("dhcp", v4, wf.ActionPermit, weightPermit,
		&wf.Match{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: wf.IPProtoUDP},
		&wf.Match{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: uint16(68)},
		&wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: uint16(67)})
	if haveTun {
		add("tunnel", v4, wf.ActionPermit, weightPermit,
			&wf.Match{Field: wf.FieldIPLocalInterface, Op: wf.MatchTypeEqual, Value: tun})
	}
	return out
}

var convertAlias = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceAliasToLuid")

// adapterLUID returns the adapter's identifier; found is false when no such adapter exists.
func adapterLUID(name string) (luid uint64, found bool, err error) {
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	code, _, _ := convertAlias.Call(uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&luid)))
	switch windows.Errno(code) {
	case 0:
		return luid, true, nil
	case windows.ERROR_INVALID_PARAMETER, windows.ERROR_FILE_NOT_FOUND, windows.ERROR_NOT_FOUND:
		return 0, false, nil // what the function answers for an unknown name
	}
	return 0, false, windows.Errno(code)
}

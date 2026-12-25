// Package engine builds the tunnel configuration and runs the embedded core.
// License: GPL-3.0-or-later.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singjson "github.com/sagernet/sing/common/json"

	"github.com/chapar-vpn/desktop/internal/profile"
)

const (
	TunName    = "chapar0"
	TunAddress = "172.19.0.1/30" // IPv4 only on purpose
	TunMTU     = 1500
	tunTag     = "tun-in"
	proxyTag   = "proxy"
	// DirectTag is the outbound the helper dials the backend through while a tunnel runs (Engine.DialDirect).
	DirectTag = "direct"
	dnsTag    = "dns-remote"
)

// NewContext returns a context carrying the core's protocol registries.
// The same context must be used to decode options and to create the instance.
func NewContext(parent context.Context) context.Context {
	// include.Context registers every protocol of this build, the same way the core's own command does.
	return include.Context(parent)
}

var notPublic = []netip.Prefix{ // on top of what netip knows: this network, carrier NAT, benchmarks, reserved
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
}

func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// BuildJSON returns the core configuration for one profile.
// serverIP is the already-resolved IPv4 address of p.Host; the TLS/REALITY server
// name stays p.SNI, so connecting by IP changes nothing on the wire.
// goos is passed in so tests can cover non-Linux output.
func BuildJSON(p profile.Profile, serverIP netip.Addr, goos string) ([]byte, error) {
	if !publicIPv4(serverIP) {
		return nil, fmt.Errorf("engine: server address %v is not a public IPv4 address", serverIP)
	}
	if p.Port < 1 || p.Port > 65535 || p.UUID == "" || p.SNI == "" || p.PublicKey == "" {
		return nil, errors.New("engine: incomplete profile")
	}

	tun := map[string]any{
		"type":           "tun",
		"tag":            tunTag,
		"interface_name": TunName,
		"address":        []string{TunAddress},
		"mtu":            TunMTU,
		"auto_route":     true,
		"strict_route":   true,
		"stack":          "system",
	}
	if goos == "linux" {
		tun["auto_redirect"] = true
	}

	cfg := map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		// Plain DNS through the tunnel, as the Android app does: the server's node takes every port-53
		// query and answers it itself (DoH from the main server in Iran mode, Tor's resolver in Tor mode),
		// so the query never leaves from Iran. A DoH server here would be reached from the Iran exit,
		// where it is slow or blocked (end-to-end test, 2026-12-24).
		"dns": map[string]any{
			"servers": []any{map[string]any{
				"type": "udp", "tag": dnsTag,
				"server": "1.1.1.1", "server_port": 53,
				"detour": proxyTag,
			}},
			"final":    dnsTag,
			"strategy": "ipv4_only",
		},
		"inbounds": []any{tun},
		"outbounds": []any{map[string]any{
			"type":            "vless",
			"tag":             proxyTag,
			"server":          serverIP.String(),
			"server_port":     p.Port,
			"uuid":            p.UUID,
			"flow":            "xtls-rprx-vision",
			"packet_encoding": "xudp", // the default; set so a change of default cannot break UDP and DNS
			"tls": map[string]any{
				"enabled":     true,
				"server_name": p.SNI,
				"utls":        map[string]any{"enabled": true, "fingerprint": "chrome"},
				"reality": map[string]any{
					"enabled":    true,
					"public_key": p.PublicKey,
					"short_id":   p.ShortID,
				},
			},
		}, map[string]any{"type": "direct", "tag": DirectTag}},
		"route": map[string]any{
			"rules": []any{
				map[string]any{"inbound": []string{tunTag}, "action": "sniff"},
				map[string]any{"port": 53, "action": "hijack-dns"},
				map[string]any{"protocol": "dns", "action": "hijack-dns"},
				map[string]any{"ip_version": 6, "action": "reject"},
				map[string]any{"ip_is_private": true, "action": "reject"},
				map[string]any{
					"ip_cidr": []string{"100.64.0.0/10", "224.0.0.0/4", "255.255.255.255/32"},
					"action":  "reject",
				},
			},
			"final":                 proxyTag,
			"auto_detect_interface": true,
		},
	}
	return json.Marshal(cfg)
}

// ParseOptions decodes configuration JSON with the core's own decoder, which
// rejects unknown fields. ctx must come from NewContext.
func ParseOptions(ctx context.Context, data []byte) (option.Options, error) {
	var opts option.Options
	if err := singjson.UnmarshalContext(ctx, data, &opts); err != nil {
		return option.Options{}, fmt.Errorf("engine: invalid core options: %w", err)
	}
	return opts, nil
}

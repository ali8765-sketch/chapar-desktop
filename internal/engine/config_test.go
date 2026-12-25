package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"testing"

	"github.com/chapar-vpn/desktop/internal/profile"
)

var testProfile = profile.Profile{
	Mode: profile.ModeIran, UUID: "123e4567-e89b-12d3-a456-426614174000",
	Host: "vpn.example.org", Port: 8443, SNI: "www.example.com",
	PublicKey: "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc", ShortID: "ab12",
}

var testIP = netip.MustParseAddr("198.51.100.7")

func build(t *testing.T, goos string) map[string]any {
	t.Helper()
	data, err := BuildJSON(testProfile, testIP, goos)
	if err != nil {
		t.Fatal(err)
	}
	ctx := NewContext(context.Background())
	if _, err := ParseOptions(ctx, data); err != nil {
		t.Fatalf("core rejected the generated options: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func obj(v any) map[string]any { return v.(map[string]any) }
func arr(v any) []any          { return v.([]any) }

func TestTunInbound(t *testing.T) {
	tun := obj(arr(build(t, "linux")["inbounds"])[0])
	addrs := arr(tun["address"])
	if len(addrs) != 1 || addrs[0] != "172.19.0.1/30" {
		t.Fatalf("tun must have exactly one IPv4 address, got %v", addrs)
	}
	if tun["interface_name"] != "chapar0" || tun["mtu"] != float64(1500) || tun["stack"] != "system" {
		t.Fatalf("unexpected tun settings: %v", tun)
	}
	if tun["auto_route"] != true || tun["strict_route"] != true || tun["auto_redirect"] != true {
		t.Fatalf("auto_route, strict_route and auto_redirect must be on: %v", tun)
	}
	if _, ok := obj(arr(build(t, "windows")["inbounds"])[0])["auto_redirect"]; ok {
		t.Fatal("auto_redirect must be Linux-only")
	}
}

func TestOutbound(t *testing.T) {
	out := arr(build(t, "linux")["outbounds"])
	if len(out) != 2 || obj(out[1])["type"] != "direct" || obj(out[1])["tag"] != "direct" {
		t.Fatalf("expected the proxy and one direct outbound, got %v", out)
	}
	o := obj(out[0])
	tls := obj(o["tls"])
	reality := obj(tls["reality"])
	if o["type"] != "vless" || o["server"] != "198.51.100.7" || o["flow"] != "xtls-rprx-vision" || o["packet_encoding"] != "xudp" ||
		tls["server_name"] != "www.example.com" || obj(tls["utls"])["fingerprint"] != "chrome" ||
		reality["enabled"] != true || reality["short_id"] != "ab12" {
		t.Fatalf("unexpected outbound: %v", o)
	}
}

func TestDNSViaProxy(t *testing.T) {
	dns := obj(build(t, "linux")["dns"])
	servers := arr(dns["servers"])
	if len(servers) != 1 {
		t.Fatalf("expected exactly one DNS server, got %d", len(servers))
	}
	s := obj(servers[0])
	if s["type"] != "udp" || s["server"] != "1.1.1.1" || s["server_port"] != float64(53) || s["detour"] != "proxy" || dns["final"] != s["tag"] {
		t.Fatalf("DNS must be plain DNS through the proxy (the node answers port 53): %v", s)
	}
	if dns["strategy"] != "ipv4_only" {
		t.Fatal("DNS strategy must be ipv4_only")
	}
}

func TestRouteRules(t *testing.T) {
	route := obj(build(t, "linux")["route"])
	if route["final"] != "proxy" || route["auto_detect_interface"] != true {
		t.Fatalf("unexpected route: %v", route)
	}
	var port53, protoDNS, noV6, noPrivate bool
	for _, r := range arr(route["rules"]) {
		m := obj(r)
		if _, ok := m["outbound"]; ok {
			// The direct outbound is only for the helper's own backend calls; no rule may route traffic there.
			t.Fatalf("no rule may name an outbound: %v", m)
		}
		switch {
		case m["port"] == float64(53) && m["action"] == "hijack-dns":
			port53 = true
		case m["protocol"] == "dns" && m["action"] == "hijack-dns":
			protoDNS = true
		case m["ip_version"] == float64(6) && m["action"] == "reject":
			noV6 = true
		case m["ip_is_private"] == true && m["action"] == "reject":
			noPrivate = true
		}
	}
	if !port53 || !protoDNS || !noV6 || !noPrivate {
		t.Fatalf("missing rule: port53=%v dns=%v noV6=%v noPrivate=%v", port53, protoDNS, noV6, noPrivate)
	}
}

func TestLogAndNoExtras(t *testing.T) {
	m := build(t, "linux")
	level := obj(m["log"])["level"]
	if level != "warn" && level != "error" && level != "fatal" && level != "panic" {
		t.Fatalf("log level too verbose: %v", level)
	}
	if _, ok := obj(m["log"])["output"]; ok {
		t.Fatal("log must not be written to a file")
	}
	if _, ok := m["experimental"]; ok {
		t.Fatal("experimental section (clash API, cache file) must be absent")
	}
}

func TestRejectsBadServerIP(t *testing.T) {
	for _, s := range []string{"10.0.0.1", "127.0.0.1", "0.0.0.0", "2001:db8::1"} {
		if _, err := BuildJSON(testProfile, netip.MustParseAddr(s), "linux"); err == nil {
			t.Fatalf("expected error for %s", s)
		}
	}
}

func TestOnlyPublicServerAddresses(t *testing.T) {
	for ip, want := range map[string]bool{
		"9.9.9.9": true, "100.63.0.1": true, "100.64.0.1": false, "10.0.0.1": false, "192.168.1.1": false,
		"127.0.0.1": false, "169.254.1.1": false, "0.1.2.3": false, "198.18.0.1": false, "224.0.0.1": false,
		"255.255.255.255": false, "2001:db8::1": false,
	} {
		if got := publicIPv4(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
}

package profile

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

const testUUID = "123e4567-e89b-12d3-a456-426614174000"

var (
	allowed = []string{"vpn.example.org"}
	testPBK = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
)

type parts struct {
	scheme, user, host, port, path string
	query                          [][2]string
	frag                           string
}

func defaults(frag string) parts {
	return parts{
		scheme: "vless", user: testUUID, host: "vpn.example.org", port: "8443", frag: frag,
		query: [][2]string{
			{"encryption", "none"}, {"flow", "xtls-rprx-vision"}, {"security", "reality"},
			{"sni", "www.example.com"}, {"fp", "chrome"}, {"pbk", testPBK},
			{"sid", "ab12"}, {"type", "tcp"},
		},
	}
}

func (p parts) with(k, v string) parts {
	q := append([][2]string(nil), p.query...)
	for i := range q {
		if q[i][0] == k {
			q[i][1] = v
			p.query = q
			return p
		}
	}
	p.query = append(q, [2]string{k, v})
	return p
}

func (p parts) without(k string) parts {
	var q [][2]string
	for _, kv := range p.query {
		if kv[0] != k {
			q = append(q, kv)
		}
	}
	p.query = q
	return p
}

func (p parts) String() string {
	var qs []string
	for _, kv := range p.query {
		qs = append(qs, kv[0]+"="+url.QueryEscape(kv[1]))
	}
	hp := p.host
	if p.port != "" {
		hp += ":" + p.port
	}
	return p.scheme + "://" + p.user + "@" + hp + p.path + "?" + strings.Join(qs, "&") + "#" + p.frag
}

func TestParseValid(t *testing.T) {
	p, err := Parse(defaults("Chapar-Iran").String(), allowed)
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != ModeIran || p.UUID != testUUID || p.Host != "vpn.example.org" ||
		p.Port != 8443 || p.SNI != "www.example.com" || p.PublicKey != testPBK || p.ShortID != "ab12" {
		t.Fatalf("unexpected profile: %+v", p)
	}
	if _, err := Parse(defaults("Chapar-Tor").with("sid", "").String(), allowed); err != nil {
		t.Fatalf("empty sid must be valid: %v", err)
	}
}

func TestParseRejects(t *testing.T) {
	d := defaults("Chapar-Iran")
	cases := map[string]string{
		"wrong scheme":     func() string { p := d; p.scheme = "vmess"; return p.String() }(),
		"bad uuid":         func() string { p := d; p.user = "not-a-uuid"; return p.String() }(),
		"port zero":        func() string { p := d; p.port = "0"; return p.String() }(),
		"port too large":   func() string { p := d; p.port = "65536"; return p.String() }(),
		"port missing":     func() string { p := d; p.port = ""; return p.String() }(),
		"host not allowed": func() string { p := d; p.host = "evil.example.net"; return p.String() }(),
		"ipv4 host":        func() string { p := d; p.host = "192.0.2.1"; return p.String() }(),
		"ipv6 host":        func() string { p := d; p.host = "[2001:db8::1]"; return p.String() }(),
		"path present":     func() string { p := d; p.path = "/x"; return p.String() }(),
		"password in user": func() string { p := d; p.user = testUUID + ":secret"; return p.String() }(),
		"unknown key":      d.with("extra", "1").String(),
		"duplicate key":    strings.Replace(d.String(), "#", "&type=tcp#", 1),
		"encryption":       d.with("encryption", "aes").String(),
		"flow":             d.with("flow", "").String(),
		"security":         d.with("security", "tls").String(),
		"fp":               d.with("fp", "firefox").String(),
		"type":             d.with("type", "ws").String(),
		"sni empty":        d.with("sni", "").String(),
		"sni ip":           d.with("sni", "192.0.2.1").String(),
		"sni no dot":       d.with("sni", "localhost").String(),
		"pbk short":        d.with("pbk", "AAAA").String(),
		"pbk padded":       d.with("pbk", testPBK+"=").String(),
		"pbk bad chars":    d.with("pbk", strings.Repeat("+", 43)).String(),
		"sid odd length":   d.with("sid", "abc").String(),
		"sid not hex":      d.with("sid", "zz").String(),
		"sid too long":     d.with("sid", strings.Repeat("ab", 9)).String(),
		"mode unknown":     defaults("Chapar-Other").String(),
		"mode missing":     defaults("").String(),
		"mode wrong case":  defaults("chapar-iran").String(),
		"garbage":          "%%%",
	}
	for _, k := range []string{"encryption", "flow", "security", "sni", "fp", "pbk", "sid", "type"} {
		cases["missing "+k] = d.without(k).String()
	}
	for name, link := range cases {
		t.Run(name, func(t *testing.T) {
			if p, err := Parse(link, allowed); err == nil {
				t.Fatalf("expected error, got %+v", p)
			}
		})
	}
}

func TestParseBoth(t *testing.T) {
	iran := defaults("Chapar-Iran").String()
	tor := defaults("Chapar-Tor").with("sid", "cd34").String()

	set, err := ParseBoth("\n"+iran+"\n\n"+tor+"\n", allowed)
	if err != nil {
		t.Fatal(err)
	}
	if set.Iran.Mode != ModeIran || set.Tor.Mode != ModeTor || set.Tor.ShortID != "cd34" {
		t.Fatalf("unexpected set: %+v", set)
	}

	bad := map[string]string{
		"empty":      "",
		"one line":   iran,
		"two iran":   iran + "\n" + iran,
		"two tor":    tor + "\n" + tor,
		"three":      iran + "\n" + tor + "\n" + iran,
		"bad second": iran + "\n" + defaults("Chapar-Tor").with("fp", "safari").String(),
	}
	for name, text := range bad {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseBoth(text, allowed); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

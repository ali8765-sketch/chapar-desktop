// Package profile parses and strictly validates the VLESS links issued by the backend.
// License: GPL-3.0-or-later.
package profile

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Mode is the service mode a profile belongs to.
type Mode string

const (
	ModeIran Mode = "Iran"
	ModeTor  Mode = "Tor"
)

// Profile holds the validated fields of one link.
type Profile struct {
	Mode      Mode
	UUID      string // lower-case
	Host      string // lower-case, always one of the allowed hosts
	Port      int
	SNI       string
	PublicKey string // base64url, no padding, decodes to 32 bytes
	ShortID   string // hex, 0-16 chars, even length
}

// Set holds both profiles returned by one /connect call.
type Set struct {
	Iran Profile
	Tor  Profile
}

var fixedQuery = map[string]string{
	"encryption": "none",
	"flow":       "xtls-rprx-vision",
	"security":   "reality",
	"fp":         "chrome",
	"type":       "tcp",
}

var freeQuery = []string{"sni", "pbk", "sid"}

var (
	uuidRE     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hostnameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
)

// Parse validates one link. allowedHosts are the server names compiled into the app.
func Parse(link string, allowedHosts []string) (Profile, error) {
	var zero Profile
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil {
		return zero, fmt.Errorf("profile: invalid URL: %w", err)
	}
	if u.Scheme != "vless" {
		return zero, errors.New("profile: scheme must be vless")
	}
	if u.Opaque != "" || u.Path != "" || u.RawQuery == "" {
		return zero, errors.New("profile: unexpected URL shape")
	}

	mode, err := modeFromFragment(u.Fragment)
	if err != nil {
		return zero, err
	}

	if u.User == nil {
		return zero, errors.New("profile: missing UUID")
	}
	if _, hasPass := u.User.Password(); hasPass {
		return zero, errors.New("profile: unexpected password in userinfo")
	}
	id := u.User.Username()
	if !uuidRE.MatchString(id) {
		return zero, errors.New("profile: invalid UUID")
	}

	host := u.Hostname()
	if host == "" {
		return zero, errors.New("profile: missing host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return zero, errors.New("profile: IP-literal hosts are not allowed")
	}
	if !hostAllowed(host, allowedHosts) {
		return zero, fmt.Errorf("profile: host %q is not an allowed server", host)
	}

	if u.Port() == "" {
		return zero, errors.New("profile: missing port")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return zero, errors.New("profile: port out of range")
	}

	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return zero, fmt.Errorf("profile: invalid query: %w", err)
	}
	for k, v := range q {
		if len(v) != 1 {
			return zero, fmt.Errorf("profile: duplicate query key %q", k)
		}
		if _, ok := fixedQuery[k]; !ok && !isFree(k) {
			return zero, fmt.Errorf("profile: unknown query key %q", k)
		}
	}
	for k, want := range fixedQuery {
		got, ok := q[k]
		if !ok {
			return zero, fmt.Errorf("profile: missing query key %q", k)
		}
		if got[0] != want {
			return zero, fmt.Errorf("profile: %s must be %q", k, want)
		}
	}
	for _, k := range freeQuery {
		if _, ok := q[k]; !ok {
			return zero, fmt.Errorf("profile: missing query key %q", k)
		}
	}

	sni := q.Get("sni")
	if len(sni) > 253 || !hostnameRE.MatchString(sni) {
		return zero, errors.New("profile: invalid sni")
	}
	if _, err := netip.ParseAddr(sni); err == nil {
		return zero, errors.New("profile: sni must not be an IP address")
	}

	pbk := q.Get("pbk")
	raw, err := base64.RawURLEncoding.Strict().DecodeString(pbk)
	if err != nil || len(raw) != 32 {
		return zero, errors.New("profile: pbk must be 32 bytes of unpadded base64url")
	}

	sid := q.Get("sid")
	if len(sid) > 16 {
		return zero, errors.New("profile: sid longer than 16 characters")
	}
	if _, err := hex.DecodeString(sid); err != nil { // also rejects odd length
		return zero, errors.New("profile: sid must be even-length hex")
	}

	return Profile{
		Mode:      mode,
		UUID:      strings.ToLower(id),
		Host:      strings.ToLower(host),
		Port:      port,
		SNI:       sni,
		PublicKey: pbk,
		ShortID:   sid,
	}, nil
}

// ParseBoth parses a text with exactly one Iran and one Tor link (blank lines ignored).
func ParseBoth(text string, allowedHosts []string) (Set, error) {
	var lines []string
	for _, l := range strings.Split(text, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) != 2 {
		return Set{}, fmt.Errorf("profile: expected exactly 2 links, got %d", len(lines))
	}
	var set Set
	var haveIran, haveTor bool
	for _, l := range lines {
		p, err := Parse(l, allowedHosts)
		if err != nil {
			return Set{}, err
		}
		switch p.Mode {
		case ModeIran:
			if haveIran {
				return Set{}, errors.New("profile: duplicate Iran profile")
			}
			set.Iran, haveIran = p, true
		case ModeTor:
			if haveTor {
				return Set{}, errors.New("profile: duplicate Tor profile")
			}
			set.Tor, haveTor = p, true
		}
	}
	return set, nil
}

func modeFromFragment(f string) (Mode, error) {
	switch f {
	case "Chapar-Iran":
		return ModeIran, nil
	case "Chapar-Tor":
		return ModeTor, nil
	}
	return "", fmt.Errorf("profile: unknown mode name %q", f)
}

func hostAllowed(host string, allowed []string) bool {
	for _, a := range allowed {
		if strings.EqualFold(host, a) {
			return true
		}
	}
	return false
}

func isFree(k string) bool {
	for _, f := range freeQuery {
		if f == k {
			return true
		}
	}
	return false
}

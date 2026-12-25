//go:build linux

// Package killswitch implements an nftables kill switch (table "inet chapar_ks").
// License: GPL-3.0-or-later.
//
// While armed, a packet may leave the machine only through the loopback, the tunnel interface, or
// from the helper's own cgroup (the core's connection to the server). Everything else, including all
// IPv6 and connections opened before arming, is dropped. The table is deliberately left in place if
// the helper crashes, so a crash blocks traffic instead of exposing it.
package killswitch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const Table = "chapar_ks"

var (
	cgroupRE = regexp.MustCompile(`^[A-Za-z0-9_.@:\-]+(/[A-Za-z0-9_.@:\-]+)*$`)
	ifaceRE  = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,15}$`)
)

// NFT arms and disarms the kill switch by feeding scripts to `nft -f -`; one script is one atomic
// netlink transaction.
type NFT struct {
	tun        string
	cgroupFile string
	run        func(stdin string, args ...string) error
}

// New returns a kill switch that always allows traffic leaving through tunName.
func New(tunName string) (*NFT, error) {
	bin, err := exec.LookPath("nft")
	if err != nil {
		return nil, fmt.Errorf("killswitch: nft binary not found: %w", err)
	}
	if !ifaceRE.MatchString(tunName) {
		return nil, errors.New("killswitch: invalid tunnel interface name")
	}
	return &NFT{tun: tunName, cgroupFile: "/proc/self/cgroup", run: execRunner(bin)}, nil
}

// Arm creates or atomically replaces the table.
func (k *NFT) Arm() error {
	cg, err := CgroupPath(k.cgroupFile)
	if err != nil {
		return err
	}
	script, err := Ruleset(k.tun, cg)
	if err != nil {
		return err
	}
	return k.run(script, "-f", "-")
}

// Disarm deletes the table; it succeeds when the table does not exist.
func (k *NFT) Disarm() error {
	return k.run("add table inet "+Table+"\ndelete table inet "+Table+"\n", "-f", "-")
}

// coreTable is the nftables table the core's auto_redirect creates. A core that crashed leaves it
// behind, still redirecting connections to a listener that no longer exists.
const coreTable = "sing-box"

// RemoveStaleCoreRules deletes the core's auto_redirect table; it succeeds when the table does not exist. The
// core gives the table a fixed name, so another program with the same core would have one of the same name:
// call it only after a crash of ours.
func (k *NFT) RemoveStaleCoreRules() error {
	return k.run("add table inet "+coreTable+"\ndelete table inet "+coreTable+"\n", "-f", "-")
}

// Armed reports whether the table exists. If nft cannot say, the answer is yes, as on Windows: a wrong "no"
// could end with an open connection. nft does not translate this message (checked with 1.0.2 and 1.1.6).
func (k *NFT) Armed() bool {
	err := k.run("", "list", "table", "inet", Table)
	return err == nil || !strings.Contains(err.Error(), "Error: No such file or directory")
}

// CgroupPath returns the cgroup v2 path of the current process without a leading slash.
func CgroupPath(file string) (string, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("killswitch: read cgroup: %w", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		p, ok := strings.CutPrefix(line, "0::")
		if !ok {
			continue
		}
		p = strings.Trim(p, "/")
		if p == "" || strings.Contains(p, "..") || !cgroupRE.MatchString(p) {
			return "", fmt.Errorf("killswitch: unusable cgroup path %q", p)
		}
		return p, nil
	}
	return "", errors.New("killswitch: cgroup v2 entry not found")
}

// HelperMark is the conntrack mark bit that labels the helper's own connections. The core's
// auto_redirect uses only the low bits of the mark (masks up to 0x2027) and keeps the other bits
// when it rewrites the conntrack mark, so this bit does not disturb it.
const HelperMark = 0x40000000

// Ruleset returns the nft script that replaces the kill-switch table.
//
// The drop decision is made in postrouting, after the core's auto_redirect has rewritten and rerouted
// redirected connections to the loopback; a drop in the output hook would see their first packet still
// headed for the physical interface and break every connection (found in the end-to-end test,
// 2026-12-24). The cgroup match is only allowed in the output hook, so output labels the helper's
// connections with HelperMark and postrouting accepts the label.
//
// There is deliberately no "ct state established" accept: it would let connections opened before
// arming keep leaving through the physical interface. Replies arrive on the input hook, which this
// table does not filter.
func Ruleset(tun, cgroup string) (string, error) {
	if !ifaceRE.MatchString(tun) {
		return "", errors.New("killswitch: invalid interface name")
	}
	if cgroup == "" || strings.Contains(cgroup, "..") || !cgroupRE.MatchString(cgroup) {
		return "", errors.New("killswitch: invalid cgroup path")
	}
	level := strings.Count(cgroup, "/") + 1
	return fmt.Sprintf(`add table inet %[1]s
delete table inet %[1]s
table inet %[1]s {
	chain label {
		type filter hook output priority filter; policy accept;
		socket cgroupv2 level %[3]d "%[4]s" ct mark set ct mark | %#[5]x
	}
	chain postrouting {
		type filter hook postrouting priority filter; policy drop;
		oifname "lo" accept
		meta nfproto ipv6 drop
		oifname "%[2]s" accept
		ct mark & %#[5]x == %#[5]x accept
		meta nfproto ipv4 udp sport 68 udp dport 67 accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
		meta nfproto ipv6 drop
		oifname "%[2]s" accept
	}
}
`, Table, tun, level, cgroup, HelperMark), nil
}

func execRunner(bin string) func(string, ...string) error {
	return func(stdin string, args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Stdin = strings.NewReader(stdin)
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(out.String())
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return fmt.Errorf("nft %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil
	}
}

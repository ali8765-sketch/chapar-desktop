//go:build linux

package killswitch

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRuleset(t *testing.T) {
	s, err := Ruleset("chapar0", "system.slice/chapar-helper.service")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"add table inet chapar_ks\ndelete table inet chapar_ks\ntable inet chapar_ks {",
		"hook output priority filter; policy accept;",
		"hook postrouting priority filter; policy drop;",
		"hook forward priority filter; policy drop;",
		`oifname "lo" accept`,
		`oifname "chapar0" accept`,
		`socket cgroupv2 level 2 "system.slice/chapar-helper.service" ct mark set ct mark | 0x40000000`,
		"ct mark & 0x40000000 == 0x40000000 accept",
		"udp sport 68 udp dport 67 accept",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("ruleset is missing %q", want)
		}
	}
	if strings.Contains(s, "ct state") || strings.Contains(s, "hook output priority filter; policy drop") {
		t.Error("no conntrack-state accept (old connections would leak) and no drop in output (breaks auto_redirect)")
	}
	// IPv6 must be dropped before any rule that could accept it.
	out := s[strings.Index(s, "chain postrouting"):]
	v6 := strings.Index(out, "meta nfproto ipv6 drop")
	for _, accept := range []string{`oifname "chapar0"`, "ct mark &", "udp sport"} {
		if i := strings.Index(out, accept); i < v6 {
			t.Errorf("%q appears before the IPv6 drop", accept)
		}
	}
}

func TestRulesetLevels(t *testing.T) {
	s, _ := Ruleset("chapar0", "a/b/c.service")
	if !strings.Contains(s, `level 3 "a/b/c.service"`) {
		t.Fatalf("wrong level:\n%s", s)
	}
}

func TestRulesetRejectsUnsafeInput(t *testing.T) {
	for _, cg := range []string{"", "/", "a\"b", "a b", "a\nb", "a/../b", "a//b", "x;flush ruleset"} {
		if _, err := Ruleset("chapar0", cg); err == nil {
			t.Errorf("cgroup %q must be rejected", cg)
		}
	}
	for _, tun := range []string{"", "a b", "toolonginterfacename", "x\"y"} {
		if _, err := Ruleset(tun, "a.service"); err == nil {
			t.Errorf("interface %q must be rejected", tun)
		}
	}
}

func TestCgroupPath(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := write("good", "0::/system.slice/chapar-helper.service\n")
	if p, err := CgroupPath(good); err != nil || p != "system.slice/chapar-helper.service" {
		t.Fatalf("got %q, %v", p, err)
	}
	v1 := write("v1", "12:cpu:/foo\n")
	root := write("root", "0::/\n")
	for _, f := range []string{v1, root, filepath.Join(dir, "missing")} {
		if _, err := CgroupPath(f); err == nil {
			t.Errorf("%s must fail", f)
		}
	}
}

func TestArmDisarmScripts(t *testing.T) {
	cg := filepath.Join(t.TempDir(), "cg")
	if err := os.WriteFile(cg, []byte("0::/system.slice/chapar-helper.service\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var scripts []string
	k := &NFT{tun: "chapar0", cgroupFile: cg, run: func(stdin string, args ...string) error {
		scripts = append(scripts, stdin)
		return nil
	}}
	if err := k.Arm(); err != nil {
		t.Fatal(err)
	}
	if err := k.Disarm(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(scripts[0], "policy drop") || scripts[1] != "add table inet chapar_ks\ndelete table inet chapar_ks\n" {
		t.Fatalf("unexpected scripts: %q", scripts)
	}
	if !k.Armed() {
		t.Fatal("fake runner returns nil, so Armed must be true")
	}
}

func TestArmedSaysYesWhenNftCannotTell(t *testing.T) {
	for msg, want := range map[string]bool{
		"": true,
		"nft list table: exit status 1: Error: No such file or directory\nlist table inet chapar_ks": false,
		"nft list table: exit status 1: Operation not permitted (you must be root)":                  true,
		"nft list table: signal: killed:":                    true,
		"fork/exec /usr/sbin/nft: no such file or directory": true,
	} {
		k := &NFT{run: func(string, ...string) error {
			if msg == "" {
				return nil
			}
			return errors.New(msg)
		}}
		if got := k.Armed(); got != want {
			t.Errorf("%q: %v, want %v", msg, got, want)
		}
	}
}

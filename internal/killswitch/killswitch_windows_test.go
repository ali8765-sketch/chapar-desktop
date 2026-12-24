package killswitch

import (
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/tailscale/wf"
)

func TestRulesBlockEverythingElse(t *testing.T) {
	blocks := map[wf.LayerID]bool{}
	for _, r := range rules("app", 42, true) {
		if r.Action != wf.ActionBlock {
			if len(r.Conditions) == 0 || r.Weight <= weightBlock || r.HardAction {
				t.Errorf("%s: a permit needs a condition and a higher weight", r.Name)
			}
			continue
		}
		if len(r.Conditions) != 0 || !r.HardAction {
			t.Errorf("%s: the block must be hard and without conditions", r.Name)
		}
		blocks[r.Layer] = true
	}
	if len(blocks) != 4 {
		t.Errorf("%d of 4 layers blocked", len(blocks))
	}
	for _, r := range rules("app", 0, false) {
		for _, c := range r.Conditions {
			if c.Field == wf.FieldIPLocalInterface {
				t.Error("a tunnel permit without a tunnel")
			}
		}
	}
}

// curl is another program, so it stands for everything that is not the helper.
func curlWorks() bool {
	return exec.Command("curl.exe", "-s", "-4", "-m", "8", "-o", "NUL", "https://www.google.com/generate_204").Run() == nil
}

func selfWorks() bool {
	c, err := net.DialTimeout("tcp4", "1.1.1.1:443", 8*time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// TestRealFilters changes the computer's firewall for a few seconds. It needs administrator rights and
// runs only when asked for (in GitHub Actions).
func TestRealFilters(t *testing.T) {
	if os.Getenv("CHAPAR_SYSTEM_TEST") == "" {
		t.Skip("set CHAPAR_SYSTEM_TEST=1 to run")
	}
	ks, err := New("chapar-test-none")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := ks.Disarm(); err != nil {
			t.Error(err)
		}
	})
	if ks.Armed() || !curlWorks() || !selfWorks() {
		t.Fatal("the network does not work before the test")
	}
	for i := range 2 { // the second time replaces the filters
		if err := ks.Arm(); err != nil {
			t.Fatal(err)
		}
		if !ks.Armed() {
			t.Fatal("not armed")
		}
		if curlWorks() {
			t.Fatalf("round %d: another program reaches the internet", i)
		}
		if !selfWorks() {
			t.Fatalf("round %d: the helper itself is blocked", i)
		}
	}
	// A crash: the session ends without Disarm. A new helper must find the filters and clear them.
	ks.sess.Close()
	if curlWorks() {
		t.Fatal("the filters vanished with the process that made them")
	}
	if ks, err = New("chapar-test-none"); err != nil {
		t.Fatal(err)
	}
	if !ks.Armed() {
		t.Fatal("a new helper does not see the filters")
	}
	if err := ks.Disarm(); err != nil {
		t.Fatal(err)
	}
	if ks.Armed() || !curlWorks() {
		t.Fatal("the network does not come back")
	}
}

package main

import (
	"context"
	"encoding/base64"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/chapar-vpn/desktop/internal/engine"
	"github.com/chapar-vpn/desktop/internal/killswitch"
	"github.com/chapar-vpn/desktop/internal/profile"
)

func curlWorks() bool {
	return exec.Command("curl.exe", "-s", "-4", "-m", "8", "-o", "NUL", "https://www.google.com/generate_204").Run() == nil
}

// waitForNetwork measures how long a person would wait after Disconnect. By name and by address, so that a
// slow DNS client can be told from a missing route.
func waitForNetwork(t *testing.T, round int) {
	start := time.Now()
	for time.Since(start) < 20*time.Second {
		byName := exec.Command("curl.exe", "-s", "-4", "-m", "3", "-o", "NUL", "https://www.google.com/generate_204").Run()
		if byName == nil {
			t.Logf("round %d: the network is back after %v", round, time.Since(start).Round(100*time.Millisecond))
			return
		}
		byAddress := exec.Command("curl.exe", "-s", "-4", "-m", "3", "-o", "NUL", "https://1.1.1.1/").Run()
		t.Logf("round %d, %v: by name: %v, by address: %v", round, time.Since(start).Round(100*time.Millisecond), byName, byAddress)
		time.Sleep(500 * time.Millisecond)
	}
	for _, args := range [][]string{{"ipconfig", "/all"}, {"route", "print", "-4"}} {
		out, _ := exec.Command(args[0], args[1:]...).CombinedOutput()
		t.Logf("%v\n%s", args, out)
	}
	t.Fatalf("round %d: the network does not come back", round)
}

// TestTunnelAndKillSwitch starts the real core with a server that is not ours, so the tunnel is up but
// leads nowhere: other programs must lose the internet, the helper's own way out must work, and stopping
// must bring everything back. Needs administrator rights; runs only when asked for (in GitHub Actions).
func TestTunnelAndKillSwitch(t *testing.T) {
	if os.Getenv("CHAPAR_SYSTEM_TEST") == "" {
		t.Skip("set CHAPAR_SYSTEM_TEST=1 to run")
	}
	if !curlWorks() {
		t.Fatal("the network does not work before the test")
	}
	ks, err := killswitch.New(engine.TunName)
	if err != nil {
		t.Fatal(err)
	}
	eng := &engine.Engine{}
	t.Cleanup(func() {
		_ = eng.Stop()
		_ = ks.Disarm()
	})
	key := make([]byte, 32)
	key[0] = 9 // the X25519 base point: a valid public key
	p := profile.Profile{
		UUID: "00000000-0000-4000-8000-000000000001", Host: "example.com", Port: 443, SNI: "example.com",
		PublicKey: base64.RawURLEncoding.EncodeToString(key),
	}
	for round := range 2 {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // a blocked curl takes 8 of them
		defer cancel()
		if err := ks.Arm(); err != nil { // the helper arms before the tunnel exists, and again after
			t.Fatal(err)
		}
		if err := eng.Start(ctx, p); err != nil {
			t.Fatal(err)
		}
		if err := ks.Arm(); err != nil {
			t.Fatal(err)
		}
		if _, err := net.InterfaceByName(engine.TunName); err != nil {
			t.Fatalf("round %d: no tunnel adapter: %v", round, err)
		}
		if curlWorks() {
			t.Fatalf("round %d: a program got around the tunnel", round)
		}
		c, err := eng.DialDirect(ctx, "tcp4", "1.1.1.1:443")
		if err != nil {
			t.Fatalf("round %d: the helper cannot reach the backend outside the tunnel: %v", round, err)
		}
		c.Close()
		if err := eng.Stop(); err != nil {
			t.Fatal(err)
		}
		if curlWorks() {
			t.Fatalf("round %d: open without a tunnel although the kill switch is armed", round)
		}
		if err := ks.Disarm(); err != nil {
			t.Fatal(err)
		}
		waitForNetwork(t, round)
	}
}

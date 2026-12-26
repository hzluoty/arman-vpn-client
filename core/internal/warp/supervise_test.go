package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/armanlife/arman-vpn-client/core/internal/evasion"
)

// fakeEngine makes this test binary stand in for the engine: run with it
// set, it says no gateway answers after a moment, as a whole failed scan
// does, and waits to be ended.
const fakeEngine = "ARMAN_VPN_TEST_FAKE_WARP"

func TestMain(m *testing.M) {
	switch os.Getenv(fakeEngine) {
	case "no-gateway":
		time.Sleep(300 * time.Millisecond)
		fmt.Println("[2026-12-02T12:00:00Z WARN  aether::masque] [-] no usable MASQUE gateway found: test")
		time.Sleep(time.Minute)
		os.Exit(0)
	case "cut-short":
		// A tunnel that comes up and is cut at once, three times.
		for range cutShortTunnels {
			time.Sleep(80 * time.Millisecond)
			fmt.Println("[2026-12-07T20:56:25Z INFO  aether::socks] [+] socks5 server listening on 127.0.0.1:10830")
			fmt.Println("[2026-12-07T20:56:45Z WARN  aether::masque] [-] MASQUE tunnel ended: tunnel exited: masque: h2 keepalive: broken pipe; reconnecting")
		}
		time.Sleep(time.Minute)
		os.Exit(0)
	case "dump":
		var b strings.Builder
		for _, a := range os.Args[1:] {
			b.WriteString("arg=" + a + "\n")
		}
		for _, k := range []string{
			"AETHER_ECH", "AETHER_ECH_DNS", "AETHER_TEAM", "AETHER_MASQUE_CONFIG",
			"AETHER_TLS_VERIFY", "AETHER_SCAN", "AETHER_MASQUE_MTU", "AETHER_MASQUE_SNI",
			"NO_COLOR",
		} {
			b.WriteString(k + "=" + os.Getenv(k) + "\n")
		}
		if path := os.Getenv("ARMAN_VPN_TEST_WARP_DUMP"); path != "" {
			_ = os.WriteFile(path, []byte(b.String()), 0o600)
		}
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// superviseWay runs supervise on the fake engine with two ways, calls
// during while the first scan runs, and returns the way the engine is on
// a moment after that scan failed.
func superviseWay(t *testing.T, during func()) int32 {
	t.Helper()
	return superviseFake(t, "no-gateway", during)
}

// superviseFake is superviseWay with the fake engine behaving as kind says.
func superviseFake(t *testing.T, kind string, during func()) int32 {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, kind)
	ways := []evasion.Tunnel{{Name: "plain"}, {Name: "fragment"}}
	e := &Engine{}
	e.ways.Store(&ways)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go e.supervise(ctx, bin, t.TempDir(), "127.0.0.1:1", ways, 0, done, make(chan struct{}))
	time.Sleep(100 * time.Millisecond)
	during()
	time.Sleep(time.Second) // the scan fails at 300 ms; the next way would start at once
	way := e.way.Load()
	cancel()
	<-done
	return way
}

// A scan that found no gateway moves on to the next way, unless the
// network went away meanwhile: then the same way is tried again.
func TestSuperviseWayAfterNetworkLoss(t *testing.T) {
	if way := superviseWay(t, func() {}); way != 1 {
		t.Fatalf("no gateway on a steady network: way %d, want the next one", way)
	}
	if way := superviseWay(t, NoteNetworkLost); way != 0 {
		t.Fatalf("no gateway while the network was away: way %d, want the same one", way)
	}
}

// A way whose tunnels are cut soon after they come up (a filter that knows
// its server name) moves on to the next way, as one that finds no gateway.
func TestSuperviseWayAfterTunnelsCutShort(t *testing.T) {
	if way := superviseFake(t, "cut-short", func() {}); way != 1 {
		t.Fatalf("tunnels cut short: way %d, want the next one", way)
	}
}

// An imported identity is passed to Aether explicitly, with TLS pinning,
// and inherited real-ECH and Zero Trust settings are stripped.
func TestImportedIdentityEngineArgumentsAndEnvironment(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteImportedIdentity(dir, &ImportedIdentity{
		PrivateKey: key,
		IPv4:       netip.MustParseAddr("172.16.0.2"),
	}); err != nil {
		t.Fatal(err)
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeEngine, "dump")
	dump := filepath.Join(t.TempDir(), "engine.txt")
	t.Setenv("ARMAN_VPN_TEST_WARP_DUMP", dump)
	for k, v := range map[string]string{
		"AETHER_ECH":          "1",
		"AETHER_ECH_DNS":      "cloudflare-ech.com",
		"AETHER_TEAM":         "acct",
		"AETHER_TEAM_ENDPOINT": "https://example.invalid",
		"AETHER_MASQUE_CONFIG": "/old/config",
		"AETHER_TLS_VERIFY":   "0",
	} {
		t.Setenv(k, v)
	}
	e := &Engine{}
	e.opts.Store(&Options{SNI: "chatgpt.com", Endpoint: "162.159.198.2:443"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = e.run(ctx, bin, dir, "127.0.0.1:10830", evasion.Tunnel{Name: "plain"}, func() {})
	}()
	deadline := time.Now().Add(5 * time.Second)
	var data []byte
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(dump); err == nil && len(b) > 0 {
			data = b
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if len(data) == 0 {
		t.Fatal("the fake engine did not record its arguments")
	}
	out := string(data)
	for _, want := range []string{
		"arg=--masque-config",
		"arg=" + ImportedIdentityPath(dir),
		"arg=--tls-verify",
		"AETHER_MASQUE_MTU=1280",
		"NO_COLOR=1",
		"AETHER_MASQUE_SNI=chatgpt.com",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Fatalf("engine input missing %q: %q", want, out)
		}
	}
	for _, key := range []string{
		"AETHER_ECH=", "AETHER_ECH_DNS=", "AETHER_TEAM=", "AETHER_TEAM_ENDPOINT=",
		"AETHER_MASQUE_CONFIG=", "AETHER_TLS_VERIFY=",
	} {
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, key) && len(line) > len(key) {
				t.Fatalf("inherited override reached the engine: %q", line)
			}
		}
	}
}

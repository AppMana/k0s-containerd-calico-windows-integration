package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/client"
)

// Exercise a cold Linux boot while its Windows mesh peer is powered off.
// The retained VyOS fixture advertises both WAN prefixes independently.
func TestRetainedLinuxBIRDColdBoot(t *testing.T) {
	if os.Getenv("LABCONTAINERS_LINUX_BIRD_COLD_BOOT") != "1" {
		t.Skip("requires a dedicated retained VyOS WAN fixture")
	}
	socket, id := os.Getenv("LABCONTAINERS_RETAINED_SOCKET"), os.Getenv("LABCONTAINERS_RETAINED_SESSION")
	if !filepath.IsAbs(socket) || id == "" {
		t.Fatal("explicit retained session and socket required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	c, err := client.Dial(ctx, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	node := func(name string) *labv1.NodeRef { return &labv1.NodeRef{SessionId: id, Node: name} }
	lifecycle := func(name string, action labv1.LifecycleAction, want string) error {
		op, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		r, err := c.RPC().Lifecycle(op, &labv1.LifecycleRequest{Node: node(name), Action: action})
		if err != nil {
			return err
		}
		if r.Name != name || r.State != want {
			return fmt.Errorf("%s %s returned %v", name, action, r)
		}
		return nil
	}
	run := func(script string) (string, error) {
		op, done := context.WithTimeout(ctx, 12*time.Second)
		defer done()
		r, err := c.RPC().Exec(op, &labv1.ExecRequest{Node: node("linux"), Argv: []string{"sh", "-ec", script}, TimeoutMillis: 10000})
		if err != nil {
			return "", err
		}
		if r.ExitCode != 0 {
			return "", fmt.Errorf("exit %d: %s %s", r.ExitCode, r.Stdout, r.Stderr)
		}
		return strings.TrimSpace(string(r.Stdout)), nil
	}
	const routes = `ip -4 route show proto bird exact 198.18.0.0/30 | grep 'via 192.0.2.1 '
ip -6 route show proto bird exact 2001:db8:ffff::/64 | grep 'via '`
	if _, err := run(routes); err != nil {
		t.Fatalf("missing initial VyOS-learned kernel routes: %v", err)
	}
	const bootID = "cat /proc/sys/kernel/random/boot_id"
	before, err := run(bootID)
	if err != nil || before == "" {
		t.Fatalf("initial boot ID: %q %v", before, err)
	}
	if err := lifecycle("windows", labv1.LifecycleAction_POWER_OFF, "stopped"); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := lifecycle("windows", labv1.LifecycleAction_START, "running"); err != nil {
			t.Errorf("restore Windows guest: %v", err)
		}
	}()
	if err := lifecycle("linux", labv1.LifecycleAction_RESTART, "running"); err != nil {
		t.Fatal(err)
	}
	var last error
	for deadline := time.Now().Add(7 * time.Minute); time.Now().Before(deadline); time.Sleep(time.Second) {
		after, err := run(bootID)
		if err != nil || after == before || after == "" {
			last = fmt.Errorf("boot ID %q: %v", after, err)
			continue
		}
		// Measure from the routing daemon's start, excluding VM and k0s boot.
		// The earlier RRAS continuity gate uses the same 90-second ceiling.
		ages, err := run("ps -C bird,bird6 -o etimes=")
		if err != nil || len(strings.Fields(ages)) != 2 {
			last = fmt.Errorf("BIRD startup %q: %v", ages, err)
			continue
		}
		for _, age := range strings.Fields(ages) {
			var seconds int
			if _, err := fmt.Sscan(age, &seconds); err != nil {
				t.Fatal(err)
			}
			if time.Duration(seconds)*time.Second > maxWindowsMeshOutage {
				diagnostic, observationErr := run(`pod=$(k0s kubectl --request-timeout=3s -n kube-system get pod -l k8s-app=calico-node --field-selector spec.nodeName=linux -o name)
for cli in birdcl birdcl6; do
  k0s kubectl --request-timeout=3s -n kube-system exec "$pod" -c calico-node -- "$cli" show status
done`)
				t.Fatalf("routing deadline exceeded: ages %s; last observation: %v; BIRD status: %s (%v)", ages, last, diagnostic, observationErr)
			}
		}
		if output, err := run(routes); err == nil {
			t.Logf("new boot %s, BIRD ages %s seconds, live kernel routes:\n%s", after, ages, output)
			return
		} else {
			last = err
		}
	}
	t.Fatalf("no cold boot with working IPv4 and IPv6 routes: %v", last)
}

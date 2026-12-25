package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/client"
)

const hostEndpointLabBinary = `C:\LabQualification\dataplane-windows-lab.test.exe`

// hostEndpointGate selects the endpoint lifecycle checks instead of a gate script.
const hostEndpointGate = "host-endpoint"

// installHostEndpointLabBinary stages the candidate's own Windows dataplane lab
// test binary, built from the same Calico revision as the candidate images.
func installHostEndpointLabBinary(t *testing.T, ctx context.Context, windows *client.Node, run func(*client.Node, ...string) []byte) {
	t.Helper()
	path := os.Getenv("LABCONTAINERS_WINDOWS_DATAPLANE_LAB_BINARY")
	if path == "" {
		t.Fatal("set LABCONTAINERS_WINDOWS_DATAPLANE_LAB_BINARY to the candidate's cni-plugin/pkg/dataplane/windows test binary")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if digest != os.Getenv("LABCONTAINERS_WINDOWS_DATAPLANE_LAB_SHA256") {
		t.Fatal("dataplane lab binary checksum mismatch")
	}
	if err := windows.Put(ctx, hostEndpointLabBinary, 0755, data); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(run(windows, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-FileHash '"+hostEndpointLabBinary+"').Hash"))); !strings.EqualFold(got, digest) {
		t.Fatalf("guest dataplane lab binary checksum %q, want %s", got, digest)
	}
}

func waitFor(t *testing.T, what string, timeout time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %s waiting for %s", timeout, what)
		}
		time.Sleep(2 * time.Second)
	}
}

// verifyHostEndpointRefusal drives calico-node's stale-address replacement of
// Calico_ep while pods run. Replacing the host endpoint under running pods
// leaves them without a host path until their sandboxes are recreated, so the
// replacement must be refused, calico-node-windows must go unready, the Node
// must get a Warning Event, and the pods must keep their host and cross-node
// paths. Clearing the refusal through a normal reconciliation restores readiness.
func verifyHostEndpointRefusal(
	t *testing.T,
	ctx context.Context,
	windows, linux *client.Node,
	exec func(*client.Node, time.Duration, ...string) *labv1.ExecResponse,
	run func(*client.Node, ...string) []byte,
	linuxIP string,
) {
	t.Helper()
	installHostEndpointLabBinary(t, ctx, windows, run)
	kubectl := func(args ...string) string {
		return strings.TrimSpace(string(run(linux, append([]string{"k0s", "kubectl"}, args...)...)))
	}
	nodeReady := func() string {
		return kubectl("-n", "kube-system", "get", "pods", "-l", "k8s-app=calico-node-windows",
			"-o", `jsonpath={.items[0].status.containerStatuses[?(@.name=="node")].ready}`)
	}
	winIP := kubectl("get", "pod", "hc-windows", "-o", "jsonpath={.status.podIP}")
	paths := func(phase string) {
		t.Helper()
		host := exec(windows, 20*time.Second, "curl.exe", "--fail", "--silent", "--show-error", "--connect-timeout", "3", "--max-time", "5", "http://"+winIP+":8080")
		if host.ExitCode != 0 || strings.TrimSpace(string(host.Stdout)) != "ok windows" {
			t.Fatalf("%s: host cannot reach hc-windows %s: exit %d %q %q", phase, winIP, host.ExitCode, host.Stdout, host.Stderr)
		}
		pod := exec(linux, 30*time.Second, "k0s", "kubectl", "exec", "hc-windows", "--", "curl.exe", "--fail", "--silent", "--show-error", "--connect-timeout", "3", "--max-time", "5", "http://"+linuxIP+":8080")
		if pod.ExitCode != 0 || strings.TrimSpace(string(pod.Stdout)) != "ok linux" {
			t.Fatalf("%s: hc-windows cannot reach hc-linux %s: exit %d %q %q", phase, linuxIP, pod.ExitCode, pod.Stdout, pod.Stderr)
		}
		t.Logf("%s: host->hc-windows and hc-windows->hc-linux ok", phase)
	}
	labMode := func(mode string) {
		t.Helper()
		r := exec(windows, 2*time.Minute, "cmd.exe", "/c", "set LABCONTAINERS_LIVE_HOST_ENDPOINT="+mode+"&& "+hostEndpointLabBinary+" -test.run TestLabLiveHostEndpointReplacement -test.v")
		t.Logf("lab %s: exit %d\n%s%s", mode, r.ExitCode, r.Stdout, r.Stderr)
		if r.ExitCode != 0 || !strings.Contains(string(r.Stdout), "--- PASS: TestLabLiveHostEndpointReplacement") {
			t.Fatalf("lab %s failed", mode)
		}
	}

	waitFor(t, "calico-node-windows node container ready", 2*time.Minute, func() bool { return nodeReady() == "true" })
	paths("before refusal")
	labMode("refuse")
	waitFor(t, "calico-node-windows node container unready", time.Minute, func() bool { return nodeReady() == "false" })
	waitFor(t, "HostEndpointReplacementRefused Warning Event on the Node", 2*time.Minute, func() bool {
		return kubectl("get", "events", "-n", "default", "--field-selector", "involvedObject.kind=Node,involvedObject.name=windows,reason=HostEndpointReplacementRefused,type=Warning",
			"-o", "jsonpath={.items[*].metadata.name}") != ""
	})
	paths("after refusal")
	labMode("clear")
	waitFor(t, "calico-node-windows node container ready again", 2*time.Minute, func() bool { return nodeReady() == "true" })
	paths("after clear")
	t.Log("WINDOWS_HOST_ENDPOINT_REFUSAL_OK")
}

// verifyRebootWithPodsLeavesNoStaleEndpoints reboots the Windows node while
// pods run. HCN namespaces do not survive the reboot but the endpoints that
// referenced them do; CNI DEL for those sandboxes must remove them instead of
// failing on the missing namespace and leaking the endpoint and its IPs.
func verifyRebootWithPodsLeavesNoStaleEndpoints(
	t *testing.T,
	ctx context.Context,
	windows, linux *client.Node,
	run func(*client.Node, ...string) []byte,
) {
	t.Helper()
	restartCtx, done := context.WithTimeout(ctx, 10*time.Minute)
	defer done()
	if err := windows.Restart(restartCtx); err != nil {
		t.Fatal("restart Windows node:", err)
	}
	waitFor(t, "calico-node-windows ready after reboot", 10*time.Minute, func() bool {
		out, err := linux.Exec(ctx, "k0s", "kubectl", "-n", "kube-system", "get", "pods", "-l", "k8s-app=calico-node-windows",
			"-o", "jsonpath={.items[0].status.containerStatuses[*].ready}")
		return err == nil && out.ExitCode == 0 && strings.TrimSpace(string(out.Stdout)) == "true true true"
	})
	waitFor(t, "hc-windows ready after reboot", 5*time.Minute, func() bool {
		out, err := linux.Exec(ctx, "k0s", "kubectl", "get", "pod", "hc-windows", "-o", "jsonpath={.status.containerStatuses[0].ready}")
		return err == nil && out.ExitCode == 0 && strings.TrimSpace(string(out.Stdout)) == "true"
	})
	const stale = `Import-Module C:\CalicoWindows\libs\hns\hns.psm1 -DisableNameChecking 3>$null; ` +
		`$ns=@(Get-HnsNamespace | ForEach-Object { $_.ID.ToLower() }); ` +
		`$dead=@(Get-HnsEndpoint | Where-Object { -not $_.IsRemoteEndpoint -and $_.Namespace -and $_.Namespace.ID -and ($ns -notcontains $_.Namespace.ID.ToLower()) }); ` +
		`$failed=0; if (Test-Path C:\var\log\calico\cni\cni.log) { $failed=@(Select-String -Path C:\var\log\calico\cni\cni.log -SimpleMatch 'hcnOpenNamespace failed in Win32: Element not found').Count }; ` +
		`'dead=' + $dead.Count + ' failed=' + $failed`
	// Kubelet garbage-collects the dead sandboxes after the reboot.
	var last string
	waitFor(t, "no endpoints left on namespaces that did not survive the reboot", 5*time.Minute, func() bool {
		last = strings.TrimSpace(string(run(windows, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", stale)))
		return strings.HasPrefix(last, "dead=0 ")
	})
	if last != "dead=0 failed=0" {
		t.Fatalf("CNI DEL failed on a vanished namespace: %s", last)
	}
	t.Log("WINDOWS_REBOOT_NO_STALE_ENDPOINTS_OK")
}

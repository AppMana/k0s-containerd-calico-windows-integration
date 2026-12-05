package main

import (
	"fmt"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/client"
)

// Kills the hc-windows pod sandbox so kubelet recreates it under the same
// workload endpoint with a new HNS endpoint, then requires the recreated pod
// to reach hc-linux. A recreated endpoint that Felix never programs keeps
// only the CNI's default policies and refuses every connection.
func recreateWindowsSandbox(
	t *testing.T,
	windows, linux *client.Node,
	exec func(*client.Node, time.Duration, ...string) *labv1.ExecResponse,
	run func(*client.Node, ...string) []byte,
	targets ...string,
) {
	t.Helper()
	k0s := `C:\LabQualification\k0s.exe`
	get := func(field string) string {
		return strings.TrimSpace(string(run(linux, "k0s", "kubectl", "get", "pod", "hc-windows", "-o", "jsonpath={"+field+"}")))
	}
	oldContainer := get(".status.containerStatuses[0].containerID")
	oldIP := get(".status.podIP")
	// containerd keeps exited sandboxes until kubelet removes them; only the
	// one whose task is running belongs to the current pod.
	running := map[string]bool{}
	for _, line := range strings.Split(string(run(windows, k0s, "ctr", "tasks", "ls")), "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[2] == "RUNNING" {
			running[f[0]] = true
		}
	}
	var sandboxes []string
	for _, id := range strings.Fields(string(run(windows, k0s, "ctr", "containers", "ls", "--quiet",
		`labels."io.kubernetes.pod.name"==hc-windows,labels."io.cri-containerd.kind"==sandbox`))) {
		if running[id] {
			sandboxes = append(sandboxes, id)
		}
	}
	if len(sandboxes) != 1 {
		t.Fatalf("expected one running hc-windows sandbox, found %q", sandboxes)
	}
	t.Logf("killing hc-windows sandbox %s (pod IP %s)", sandboxes[0], oldIP)
	run(windows, k0s, "ctr", "tasks", "kill", "--signal", "SIGKILL", sandboxes[0])

	deadline := time.Now().Add(4 * time.Minute)
	var container string
	for {
		container = get(".status.containerStatuses[0].containerID")
		if container != "" && container != oldContainer && get(".status.containerStatuses[0].ready") == "true" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hc-windows was not recreated: container %q ready %q", container, get(".status.containerStatuses[0].ready"))
		}
		time.Sleep(2 * time.Second)
	}
	cid := strings.TrimPrefix(container, "containerd://")
	t.Logf("recreated hc-windows container %s pod IP %s", cid, get(".status.podIP"))

	// Felix programs a new endpoint within seconds; a minute is far beyond that.
	for _, target := range targets {
		deadline := time.Now().Add(time.Minute)
		for {
			r := exec(windows, 20*time.Second, k0s, "ctr", "tasks", "exec", "--exec-id", fmt.Sprintf("recreate-%d", time.Now().UnixNano()), cid,
				"curl.exe", "--fail", "--silent", "--show-error", "--connect-timeout", "3", "--max-time", "5", "http://"+target+":8080")
			if r.ExitCode == 0 && strings.TrimSpace(string(r.Stdout)) == "ok linux" {
				t.Logf("recreated sandbox reached %s", target)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("recreated sandbox cannot reach %s: exit %d stdout %q stderr %q", target, r.ExitCode, r.Stdout, r.Stderr)
			}
			time.Sleep(2 * time.Second)
		}
	}
	t.Log("WINDOWS_SANDBOX_RECREATE_OK")
}

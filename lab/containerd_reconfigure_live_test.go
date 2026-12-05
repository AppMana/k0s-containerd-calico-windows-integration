package main

import (
	"os"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/artifact"
)

// reconfigureCase is lab check 6, last in a cimfs run, after every result
// whose verdict depends on the snapshotter. The node serves cimfs, so it
// switches to windows, repeats that, and switches back. It runs as its own
// subtest and only when nothing before it failed.
func (l *imageVolumeLab) reconfigureCase() {
	path, sum := os.Getenv("LABCONTAINERS_RECONFIGURE_TRANSACTION"), os.Getenv("LABCONTAINERS_RECONFIGURE_TRANSACTION_SHA256")
	if path == "" {
		l.t.Log("RECONFIGURE skipped: LABCONTAINERS_RECONFIGURE_TRANSACTION is unset")
		return
	}
	if l.t.Failed() {
		l.t.Log("RECONFIGURE skipped: an earlier check failed, and the node is left as it was for its evidence")
		return
	}
	l.t.Run("containerd-reconfigure", func(st *testing.T) {
		sub := *l
		sub.t = st
		sub.reconfigure(path, sum)
	})
}

func (l *imageVolumeLab) reconfigure(path, sum string) {
	t := l.t
	transaction, err := artifact.ReadFile(l.ctx, path, sum)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.windows.Put(l.ctx, reconfigureTransactionPath, 0o600, transaction); err != nil {
		t.Fatal(err)
	}
	step := func(name string, r *labv1.ExecResponse) {
		t.Logf("RECONFIGURE_STEP %s exit=%d\n--- stdout\n%s\n--- stderr\n%s\n--- end %s", name, r.ExitCode, r.Stdout, r.Stderr, name)
	}
	state := func(name string) map[string]string {
		m := l.ps(time.Minute, reconfigureStateScript)
		l.report("windows", "reconfigure", name, imageVolumeResult{}, m)
		return m
	}
	plugins := func(name, snapshotter string) {
		r := l.exec(l.windows, time.Minute, append(append([]string(nil), l.windowsCtr...), "plugins", "ls")...)
		step(name+"-plugins", r)
		for _, p := range reconfigureServing(snapshotter) {
			if !pluginOK(string(r.Stdout), p[0], p[1]) {
				t.Errorf("%s: plugin %s %s is not ok", name, p[0], p[1])
			}
		}
	}
	run := func(name, snapshotter, configPath string, inspect bool) *labv1.ExecResponse {
		r := l.exec(l.windows, 10*time.Minute, reconfigureArgs(snapshotter, configPath, inspect)...)
		step(name, r)
		return r
	}
	result := func(r *labv1.ExecResponse) string { return reconfigureResult(string(r.Stdout)) }
	inspect := func(name, target string, onTarget bool, selects string) {
		r := run(name, target, reconfigureConfigPath, true)
		in, err := parseReconfigureInspection(string(r.Stdout))
		if r.ExitCode != 0 || err != nil || in.Config != reconfigureConfigPath || in.Target != target || in.OnTarget != onTarget || !in.selects(selects) {
			t.Errorf("%s: exit %d %+v %v; want onTarget=%t selecting %s", name, r.ExitCode, in, err, onTarget, selects)
		}
	}

	// 1. Kubelet stopped; what the transaction parses, verbatim; both inspections.
	stopped := l.exec(l.windows, 3*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", reconfigureStopKubelet)
	step("1-stop-kubelet", stopped)
	if stopped.ExitCode != 0 {
		t.Fatal("kubelet did not stop")
	}
	original := state("1-before")
	step("1-raw", l.exec(l.windows, 2*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", reconfigureRawScript(l.windowsCtr)))
	inspect("1-inspect-cimfs", "cimfs", true, "cimfs")
	inspect("1-inspect-windows", "windows", false, "cimfs")
	// The service runs with --config runtime.toml; without -ConfigPath the
	// transaction compares that against its default path and must refuse.
	if r := run("1-inspect-default-config-path", "windows", "", true); r.ExitCode == 0 || !strings.Contains(string(r.Stdout)+string(r.Stderr), reconfigureConfigPath) {
		t.Errorf("default config path: exit %d, the refusal does not name the served %s", r.ExitCode, reconfigureConfigPath)
	}

	// Refusals stop nothing and change nothing.
	if r := run("refuse-bogus-snapshotter", "bogus", reconfigureConfigPath, false); r.ExitCode == 0 {
		t.Error("bogus snapshotter accepted")
	}
	copyState := l.ps(time.Minute, reconfigureCopyScript)
	if r := run("refuse-unserved-copy", "windows", copyState["IV_RC_COPY"], false); r.ExitCode == 0 || !strings.Contains(string(r.Stdout)+string(r.Stderr), "serves") {
		t.Errorf("an unserved configuration copy: exit %d", r.ExitCode)
	}
	if after := state("refusals-after"); after["IV_RC_PID"] != original["IV_RC_PID"] || after["IV_RC_START"] != original["IV_RC_START"] || after["IV_RC_CONFIG_SHA256"] != original["IV_RC_CONFIG_SHA256"] {
		t.Errorf("a refusal changed the runtime: %v -> %v", original, after)
	}

	// 2. Switch to windows.
	if r := run("2-reconfigure-windows", "windows", reconfigureConfigPath, false); r.ExitCode != 0 || result(r) != "CHANGED" {
		t.Fatalf("reconfigure to windows: exit %d", r.ExitCode)
	}
	switched := state("2-after")
	if switched["IV_RC_PID"] == original["IV_RC_PID"] || switched["IV_RC_CONFIG_SHA256"] == original["IV_RC_CONFIG_SHA256"] {
		t.Errorf("windows switch did not restart with a new configuration: %v -> %v", original, switched)
	}
	inspect("2-inspect-windows", "windows", true, "windows")
	plugins("2", "windows")

	// 3. The same request again changes nothing and restarts nothing.
	if r := run("3-reconfigure-windows-again", "windows", reconfigureConfigPath, false); r.ExitCode != 0 || result(r) != "UNCHANGED" {
		t.Errorf("repeat: exit %d", r.ExitCode)
	}
	if again := state("3-after"); again["IV_RC_PID"] != switched["IV_RC_PID"] || again["IV_RC_START"] != switched["IV_RC_START"] || again["IV_RC_CONFIG_SHA256"] != switched["IV_RC_CONFIG_SHA256"] {
		t.Errorf("the repeat restarted or rewrote: %v -> %v", switched, again)
	}

	// 4. Back to cimfs: the configuration is byte-identical to the original.
	if r := run("4-reconfigure-cimfs", "cimfs", reconfigureConfigPath, false); r.ExitCode != 0 || result(r) != "CHANGED" {
		t.Fatalf("reconfigure to cimfs: exit %d", r.ExitCode)
	}
	if back := state("4-after"); back["IV_RC_CONFIG_SHA256"] != original["IV_RC_CONFIG_SHA256"] {
		t.Errorf("restored configuration %s, original %s", back["IV_RC_CONFIG_SHA256"], original["IV_RC_CONFIG_SHA256"])
	}
	inspect("4-inspect-cimfs", "cimfs", true, "cimfs")
	plugins("4", "cimfs")

	// 5. Kubelet back; the node is Ready.
	step("5-start-kubelet", l.exec(l.windows, 2*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", reconfigureStartKubelet))
	r := l.exec(l.linux, 6*time.Minute, "k0s", "kubectl", "wait", "--for=condition=Ready", "node/windows", "--timeout=5m")
	step("5-node-ready", r)
	if r.ExitCode != 0 {
		t.Error("node windows not Ready after kubelet restart")
	}
}

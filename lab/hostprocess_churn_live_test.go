package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type hostProcessPhase struct {
	name                          string
	cycles, podsPerCycle          int
	ran, succeeded, firstFailure  int
	failures                      []string
	createMS, deleteMS, sandboxMS []int64
}

func (p *hostProcessPhase) fail(l *imageVolumeLab, n int, format string, args ...any) {
	msg := fmt.Sprintf("cycle %s-%d: ", p.name, n) + fmt.Sprintf(format, args...)
	p.failures = append(p.failures, msg)
	if p.firstFailure == 0 {
		p.firstFailure = n
	}
	l.t.Logf("HOSTPROCESS_FAILURE phase=%s %s", p.name, msg)
}

func hostProcessSpread(ms []int64) string {
	if len(ms) == 0 {
		return "n/a"
	}
	s := append([]int64(nil), ms...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return fmt.Sprintf("%d/%d/%d/%d", s[0], s[len(s)/2], s[len(s)*99/100], s[len(s)-1])
}

func (l *imageVolumeLab) applyJSON(name string, obj any) {
	l.t.Helper()
	body, err := json.Marshal(obj)
	if err != nil {
		l.t.Fatal(err)
	}
	if out, err := l.linux.Commands().Pipe(l.ctx, bytes.NewReader(body), "k0s", "kubectl", "apply", "-f", "-"); err != nil {
		l.t.Fatalf("apply %s: %s: %v", name, out, err)
	}
}

// hostProcessCycle runs one cycle: create the cycle's pods, wait for each to
// finish with its probe line, delete them, and wait for their sandboxes and
// containers to leave the runtime.
func (l *imageVolumeLab) hostProcessCycle(p *hostProcessPhase, n int, hostname string) {
	cycle := fmt.Sprintf("%s-%d", p.name, n)
	selector := hostProcessCycleLabel + "=" + cycle
	list := v1.List{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "List"}}
	var names []string
	for k := 0; k < p.podsPerCycle; k++ {
		name := fmt.Sprintf("hp-%s-%d", cycle, k)
		names = append(names, name)
		raw, err := json.Marshal(hostProcessChurnPod(name, cycle))
		if err != nil {
			l.t.Fatal(err)
		}
		list.Items = append(list.Items, runtime.RawExtension{Raw: raw})
	}
	p.ran++
	l.t.Logf("HOSTPROCESS_CYCLE phase=%s n=%d pods=%d", p.name, n, p.podsPerCycle)

	w := time.Now()
	l.applyJSON(cycle, list)
	var pods v1.PodList
	for {
		if err := json.Unmarshal([]byte(l.kubectl(30*time.Second, "get", "pods", "-n", hostProcessNamespace, "-l", selector, "-o", "json")), &pods); err != nil {
			l.t.Fatal(err)
		}
		finished := len(pods.Items) == p.podsPerCycle
		for _, pod := range pods.Items {
			finished = finished && (pod.Status.Phase == v1.PodSucceeded || pod.Status.Phase == v1.PodFailed)
		}
		if finished {
			break
		}
		if time.Since(w) > 120*time.Second {
			break
		}
		time.Sleep(time.Second)
	}
	p.createMS = append(p.createMS, time.Since(w).Milliseconds())
	ok := 0
	for _, pod := range pods.Items {
		if pod.Status.Phase != v1.PodSucceeded {
			p.fail(l, n, "%s phase %s reason %q message %q not Succeeded within 120s: %s", pod.Name, pod.Status.Phase, pod.Status.Reason, pod.Status.Message,
				l.kubectl(time.Minute, "describe", "pod", "-n", hostProcessNamespace, pod.Name))
			continue
		}
		cs := pod.Status.ContainerStatuses
		if len(cs) != 1 || cs[0].State.Terminated == nil || cs[0].State.Terminated.ExitCode != 0 {
			p.fail(l, n, "%s container status %+v", pod.Name, cs)
			continue
		}
		out := l.kubectl(30*time.Second, "logs", "-n", hostProcessNamespace, pod.Name)
		if !strings.EqualFold(strings.TrimSpace(out), hostname) {
			p.fail(l, n, "%s printed %q, want %q", pod.Name, out, hostname)
			continue
		}
		ok++
	}
	if len(pods.Items) != p.podsPerCycle {
		p.fail(l, n, "%d of %d pods exist", len(pods.Items), p.podsPerCycle)
	}
	p.succeeded += ok

	w = time.Now()
	r := l.exec(l.linux, 75*time.Second, "k0s", "kubectl", "--request-timeout=70s", "delete", "pods", "-n", hostProcessNamespace, "-l", selector, "--wait=true", "--timeout=60s")
	p.deleteMS = append(p.deleteMS, time.Since(w).Milliseconds())
	if r.ExitCode != 0 {
		p.fail(l, n, "delete did not finish within 60s: exit %d %s %s %s", r.ExitCode, r.Stdout, r.Stderr,
			l.kubectl(time.Minute, "get", "pods", "-n", hostProcessNamespace, "-l", selector, "-o", "wide"))
	}

	w = time.Now()
	for {
		m := l.ps(time.Minute, hostProcessCRIObjectsScript(l.windowsCtr, names))
		if m["IV_HP_CRI_OBJECTS"] == "0" {
			break
		}
		if time.Since(w) > 60*time.Second {
			p.fail(l, n, "%s runtime objects remain 60s after deletion", m["IV_HP_CRI_OBJECTS"])
			break
		}
		time.Sleep(time.Second)
	}
	p.sandboxMS = append(p.sandboxMS, time.Since(w).Milliseconds())
}

// hostProcessCase is the CimFS HostProcess go/no-go: 200 serial cycles and
// 100 cycles of 4 parallel pods on the Windows node, under a heartbeat, with
// the node inventory, crash evidence and containerd log checked afterwards.
func (l *imageVolumeLab) hostProcessCase() {
	t := l.t
	node := l.ps(time.Minute, hostProcessNodeScript)
	l.report("windows", "hostprocess/"+string(l.windowsSnap), "node", imageVolumeResult{}, node)
	if node["IV_HP_REFS_START"] != "1" || node["IV_HP_REFS"] != "Running" {
		t.Fatalf("ReFS is not loaded at boot: start=%s state=%s", node["IV_HP_REFS_START"], node["IV_HP_REFS"])
	}
	probePath := os.Getenv("LABCONTAINERS_CIMFS_MOUNT_PROBE")
	if probePath == "" {
		t.Fatal("set LABCONTAINERS_CIMFS_MOUNT_PROBE to the worker playbook's cimfs_mount_probe.ps1")
	}
	probe, err := os.ReadFile(probePath)
	if err != nil {
		t.Fatal(err)
	}
	pr := l.exec(l.windows, 2*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", string(probe))
	t.Logf("HOSTPROCESS_CIMFS_PROBE exit=%d %s %s", pr.ExitCode, strings.TrimSpace(string(pr.Stdout)), strings.TrimSpace(string(pr.Stderr)))
	if pr.ExitCode != 0 || !strings.Contains(string(pr.Stdout), "CIMFS_MOUNT_OK") {
		t.Fatal("CimFS does not mount a probe CIM")
	}
	imported := l.ps(30*time.Minute, hostProcessImageScript(l.windowsCtr, l.windowsSnap))
	l.report("windows", "hostprocess/"+string(l.windowsSnap), "image", imageVolumeResult{}, imported)
	if imported["IV_HP_IMAGE_DIGEST"] != hostProcessImageDigest {
		t.Fatalf("imported %s at %s, want %s", hostProcessImage, imported["IV_HP_IMAGE_DIGEST"], hostProcessImageDigest)
	}
	images := runtimeimages.Images{Command: l.windowsCtr, Snapshotter: string(l.windowsSnap)}
	if err := images.RequireReady(l.ctx, l.windows.Commands(), []string{hostProcessImage}); err != nil {
		t.Fatal(err)
	}
	l.applyJSON(hostProcessNamespace, &v1.Namespace{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Namespace"},
		ObjectMeta: metav1.ObjectMeta{Name: hostProcessNamespace, Labels: map[string]string{"pod-security.kubernetes.io/enforce": "privileged"}},
	})
	hostname := node["IV_HP_HOSTNAME"]
	inventory := hostProcessInventoryScript(l.windowsCtr, l.windowsSnap)
	before := l.ps(5*time.Minute, inventory)
	t.Cleanup(func() { l.hostProcessCrashEvidence(before["IV_HP_NODE_TIME"]) })
	l.report("windows", "hostprocess/"+string(l.windowsSnap), "inventory-before", imageVolumeResult{}, before)

	var mu sync.Mutex
	var hb hostProcessHeartbeat
	ctx, stop := context.WithCancel(l.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(10 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			r, err := l.try(l.windows, 9*time.Second, "hostname")
			alive := err == nil && r.ExitCode == 0
			rr, err := l.try(l.linux, 15*time.Second, "k0s", "kubectl", "--request-timeout=10s", "get", "node", "windows", "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`)
			ready := err == nil && rr.ExitCode == 0 && strings.TrimSpace(string(rr.Stdout)) == "True"
			mu.Lock()
			hb.record(alive)
			if !ready {
				hb.notReady++
			}
			missed := hb.missed
			mu.Unlock()
			if !alive || !ready {
				t.Logf("HOSTPROCESS_HEARTBEAT %s alive=%t ready=%t consecutive_missed=%d", time.Now().UTC().Format(time.RFC3339), alive, ready, missed)
			}
		}
	}()
	healthy := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return !hb.lost() && hb.notReady == 0
	}

	phases := []*hostProcessPhase{
		{name: "a", cycles: hostProcessSerialCycles, podsPerCycle: 1},
		{name: "b", cycles: hostProcessParallelCycles, podsPerCycle: hostProcessParallelPods},
	}
	aborted := ""
run:
	for _, p := range phases {
		for n := 1; n <= p.cycles; n++ {
			if !healthy() {
				aborted = fmt.Sprintf("node lost its heartbeat or Ready before cycle %s-%d", p.name, n)
				p.fail(l, n, "%s", aborted)
				break run
			}
			l.hostProcessCycle(p, n, hostname)
		}
	}
	stop()
	<-done

	var after map[string]string
	var diff []string
	if aborted == "" {
		w := time.Now()
		for {
			after = l.ps(5*time.Minute, inventory)
			diff = hostProcessInventoryDiff(before, after)
			if len(diff) == 0 || time.Since(w) > 3*time.Minute {
				break
			}
			time.Sleep(10 * time.Second)
		}
		l.report("windows", "hostprocess/"+string(l.windowsSnap), "inventory-after", imageVolumeResult{}, after)
	}

	var violations []string
	if aborted != "" {
		violations = append(violations, "1 crash/hang: "+aborted)
	}
	if r, err := l.try(l.windows, 10*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", hostProcessEventsScript(before["IV_HP_NODE_TIME"])); err != nil || r.ExitCode != 0 {
		violations = append(violations, fmt.Sprintf("1 crash/hang: node events unreadable: %v %+v", err, r))
	} else {
		out := string(r.Stdout)
		events, err := parseImageVolumeMeasurements(out)
		if err != nil {
			t.Fatal(err)
		}
		var system, logLines []string
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.HasPrefix(line, "HP_SYSTEM_EVENT ") {
				system = append(system, line)
			}
			if strings.HasPrefix(line, "HP_LOG ") {
				logLines = append(logLines, strings.TrimPrefix(line, "HP_LOG "))
			}
		}
		for _, e := range system {
			t.Log(e)
		}
		if events["IV_HP_BUGCHECK_EVENTS"] != "0" || events["IV_HP_KERNEL_POWER_EVENTS"] != "0" {
			violations = append(violations, fmt.Sprintf("1 crash/hang: bugcheck events %s, kernel-power events %s", events["IV_HP_BUGCHECK_EVENTS"], events["IV_HP_KERNEL_POWER_EVENTS"]))
		}
		counts, errs := hostProcessLogMatches(strings.Join(logLines, "\n"))
		matched := map[string]string{"IV_HP_CONTAINERD_EVENTS": events["IV_HP_CONTAINERD_EVENTS"], "IV_HP_ERROR_LINES": fmt.Sprint(len(errs))}
		for _, pattern := range hostProcessLogPatterns {
			matched["IV_HP_GREP_"+strings.ToUpper(strings.NewReplacer(" ", "_", "/", "_").Replace(pattern))] = fmt.Sprint(counts[pattern])
			if counts[pattern] != 0 {
				violations = append(violations, fmt.Sprintf("7 containerd log: %d lines match %q", counts[pattern], pattern))
			}
		}
		l.report("windows", "hostprocess/"+string(l.windowsSnap), "containerd-log", imageVolumeResult{}, matched)
		for _, e := range errs {
			t.Logf("HOSTPROCESS_CONTAINERD_ERROR %s", e)
		}
		if len(logLines) == 0 {
			violations = append(violations, "7 containerd log: no containerd events found, so the log could not be checked")
		}
	}
	if hb.lost() || hb.notReady != 0 {
		violations = append(violations, fmt.Sprintf("1 crash/hang: heartbeat max consecutive misses %d, not-Ready samples %d", hb.maxMissed, hb.notReady))
	}
	for _, p := range phases {
		pods := p.ran * p.podsPerCycle
		first := "none"
		if p.firstFailure != 0 {
			first = fmt.Sprintf("%s-%d", p.name, p.firstFailure)
		}
		t.Logf("HOSTPROCESS_RESULT phase=%s cycles=%d/%d pods=%d succeeded=%d failures=%d first_failure=%s create_ms_min/p50/p99/max=%s delete_ms=%s sandbox_gone_ms=%s",
			p.name, p.ran, p.cycles, pods, p.succeeded, len(p.failures), first, hostProcessSpread(p.createMS), hostProcessSpread(p.deleteMS), hostProcessSpread(p.sandboxMS))
		if p.ran != p.cycles || p.succeeded != p.cycles*p.podsPerCycle || len(p.failures) != 0 {
			violations = append(violations, fmt.Sprintf("2/3 phase %s: %d of %d pods succeeded, %d failures, first at %s", p.name, p.succeeded, p.cycles*p.podsPerCycle, len(p.failures), first))
		}
	}
	for _, d := range diff {
		violations = append(violations, "3-6 inventory: "+d)
	}
	if aborted == "" {
		if s := strings.TrimSpace(l.kubectl(time.Minute, "get", "pods", "-n", hostProcessNamespace, "-o", "name")); s != "" {
			violations = append(violations, "3 stuck pods: "+s)
		}
	}
	t.Logf("HOSTPROCESS_HEARTBEAT_SUMMARY samples=%d max_consecutive_missed=%d not_ready=%d", hb.samples, hb.maxMissed, hb.notReady)
	if len(violations) == 0 {
		t.Log("HOSTPROCESS_GO_NO_GO verdict=GO")
		return
	}
	for _, v := range violations {
		t.Errorf("HOSTPROCESS_GO_NO_GO verdict=NO-GO %s", v)
	}
}

// hostProcessCrashEvidence runs when the test failed: it waits for the node
// to answer again after a bugcheck reboot, logs bugcheck and power events and
// the dumps written since start, and saves minidumps to
// LABCONTAINERS_HOSTPROCESS_DUMP_DIR.
func (l *imageVolumeLab) hostProcessCrashEvidence(start string) {
	t := l.t
	if !t.Failed() || start == "" {
		return
	}
	ps := func(timeout time.Duration, script string) (string, bool) {
		r, err := l.try(l.windows, timeout, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
		return func() string {
			if r == nil {
				return ""
			}
			return string(r.Stdout)
		}(), err == nil && r.ExitCode == 0
	}
	deadline := time.Now().Add(20 * time.Minute)
	for {
		if _, ok := ps(30*time.Second, "hostname"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Log("HOSTPROCESS_EVIDENCE node did not answer within 20 minutes")
			return
		}
		time.Sleep(15 * time.Second)
	}
	if out, ok := ps(10*time.Minute, hostProcessEventsScript(start)); ok {
		for _, line := range strings.Split(out, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.HasPrefix(line, "HP_SYSTEM_EVENT ") || strings.HasPrefix(line, "IV_HP_BUGCHECK") || strings.HasPrefix(line, "IV_HP_KERNEL_POWER") {
				t.Logf("HOSTPROCESS_EVIDENCE %s", line)
			}
		}
	}
	out, ok := ps(10*time.Minute, hostProcessDumpScript(start))
	if !ok {
		t.Log("HOSTPROCESS_EVIDENCE dump listing failed")
		return
	}
	dir := os.Getenv("LABCONTAINERS_HOSTPROCESS_DUMP_DIR")
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "HP_DUMP ") {
			t.Logf("HOSTPROCESS_EVIDENCE %s", line)
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || fields[0] != "HP_MINIDUMP" {
			continue
		}
		if dir == "" {
			t.Logf("HOSTPROCESS_EVIDENCE minidump %s not saved: LABCONTAINERS_HOSTPROCESS_DUMP_DIR is unset", fields[1])
			continue
		}
		data, err := base64.StdEncoding.DecodeString(fields[2])
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, fields[1]), data, 0o644)
		}
		t.Logf("HOSTPROCESS_EVIDENCE minidump %s saved to %s: %v", fields[1], dir, err)
	}
}

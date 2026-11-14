package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/checkpoint"
	"github.com/appmana/labcontainers/pkg/client"
	"github.com/appmana/labcontainers/pkg/components"
	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
	clab "github.com/appmana/labcontainers/pkg/containerlab"
	"github.com/appmana/labcontainers/pkg/kubernetes/kube"
	"github.com/appmana/labcontainers/pkg/network"
	"github.com/appmana/labcontainers/pkg/network/vyos"
	"github.com/appmana/labcontainers/pkg/phase"
	"github.com/appmana/labcontainers/pkg/probe"
	winprovision "github.com/appmana/labcontainers/pkg/windows"
	"github.com/srl-labs/containerlab/types"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// upgradeLab is the running lab and the few ways the test reaches into it.
type upgradeLab struct {
	t       *testing.T
	ctx     context.Context
	c       *client.Client
	lab     *client.Session
	in      upgradeInputs
	nodes   []upgradeLinuxNode
	wanPort string
	ports   []string
	linux   *client.Node
	windows *client.Node
	marks   []probe.Mark
}

func upgradePS(script string) []string {
	return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + script}
}

// try runs a command and reports failure as an error: a phase decides what a
// failure means. Transport errors are never read as a guest result.
func (u *upgradeLab) try(node *client.Node, timeout time.Duration, argv ...string) (string, error) {
	ctx, done := context.WithTimeout(u.ctx, timeout+10*time.Second)
	defer done()
	r, err := u.c.RPC().Exec(ctx, &labv1.ExecRequest{Node: node.Ref(), Argv: argv, TimeoutMillis: timeout.Milliseconds()})
	if err != nil {
		return "", fmt.Errorf("%s: control channel: %w", node.Ref().GetNode(), err)
	}
	if r.ExitCode != 0 {
		return string(r.Stdout), fmt.Errorf("%s: %s exited %d: %s %s", node.Ref().GetNode(), strings.Join(argv, " "), r.ExitCode, bytes.TrimSpace(r.Stdout), bytes.TrimSpace(r.Stderr))
	}
	return string(r.Stdout), nil
}

func (u *upgradeLab) sh(node *client.Node, timeout time.Duration, script string) (string, error) {
	return u.try(node, timeout, "sh", "-ec", script)
}

func (u *upgradeLab) ps(timeout time.Duration, script string) (string, error) {
	return u.try(u.windows, timeout, upgradePS(script)...)
}

func (u *upgradeLab) kubectl(timeout time.Duration, args ...string) (string, error) {
	return u.try(u.linux, timeout, append([]string{"k0s", "kubectl", "--request-timeout=20s"}, args...)...)
}

// until retries a check that is expected to become true, and returns the
// last failure when it does not.
func (u *upgradeLab) until(within time.Duration, check func() error) error {
	deadline := time.Now().Add(within)
	for {
		err := check()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || u.ctx.Err() != nil {
			return err
		}
		time.Sleep(3 * time.Second)
	}
}

func (u *upgradeLab) put(node *client.Node, path string, mode uint32, data []byte) error {
	ctx, done := context.WithTimeout(u.ctx, 10*time.Minute)
	defer done()
	return node.Put(ctx, path, mode, data)
}

func (u *upgradeLab) apply(objects ...runtime.Object) error {
	list := &metav1.List{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "List"}}
	for _, object := range objects {
		list.Items = append(list.Items, runtime.RawExtension{Object: object})
	}
	body, err := json.Marshal(list)
	if err != nil {
		return err
	}
	ctx, done := context.WithTimeout(u.ctx, 2*time.Minute)
	defer done()
	if out, err := u.linux.Commands().Pipe(ctx, bytes.NewReader(body), "k0s", "kubectl", "apply", "-f", "-"); err != nil {
		return fmt.Errorf("apply: %s: %w", out, err)
	}
	return nil
}

func (u *upgradeLab) script(side, name string) ([]byte, error) {
	return os.ReadFile(filepath.Join(u.in.ScriptsDir, side, name))
}

func (u *upgradeLab) nodeObject(name string) (v1.Node, error) {
	var node v1.Node
	out, err := u.kubectl(30*time.Second, "get", "node", name, "-o", "json")
	if err != nil {
		return node, err
	}
	return node, json.Unmarshal([]byte(out), &node)
}

func nodeReady(node v1.Node) bool {
	for _, condition := range node.Status.Conditions {
		if condition.Type == v1.NodeReady {
			return condition.Status == v1.ConditionTrue
		}
	}
	return false
}

// nodesReady requires every node Ready, the Linux nodes on kubernetes and the
// Windows node on windowsKubernetes.
func (u *upgradeLab) nodesReady(within time.Duration, kubernetes, windowsKubernetes string) error {
	return u.until(within, func() error {
		for _, name := range append(u.linuxNames(), "windows") {
			node, err := u.nodeObject(name)
			if err != nil {
				return err
			}
			want := "v" + kubernetes + "+k0s"
			if name == "windows" {
				want = "v" + windowsKubernetes
			}
			if !nodeReady(node) || node.Status.NodeInfo.KubeletVersion != want {
				return fmt.Errorf("node %s: ready=%v kubelet=%s, want %s", name, nodeReady(node), node.Status.NodeInfo.KubeletVersion, want)
			}
		}
		return nil
	})
}

func (u *upgradeLab) linuxNames() []string {
	var names []string
	for _, node := range u.nodes {
		names = append(names, node.Name)
	}
	return names
}

// operatorAccess gives the operator workstation what an operator has: an SSH
// identity the Linux hosts accept, the cluster repository layout the apply
// script expects, and the downloads the node scripts fetch. It is repeated
// when a lab is restored into a new session, whose workstation is new.
func (u *upgradeLab) operatorAccess() error {
	operator := u.lab.Node("operator")
	key, err := u.sh(operator, time.Minute, `mkdir -p /root/.ssh /lab/repo/bin/linux/amd64 /lab/repo/a/b/c/d /lab/mirror
test -f /root/.ssh/id_rsa || ssh-keygen -q -t rsa -b 3072 -N '' -f /root/.ssh/id_rsa
printf 'Host *\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n' > /root/.ssh/config
ln -sf /stage/k0sctl /lab/repo/bin/linux/amd64/k0sctl
pgrep -x labmirror >/dev/null || nohup /stage/labmirror --root /stage/mirror --state /lab/mirror --crl-url http://`+upgradeOperatorAddress+`/mirror.crl >> /lab/mirror.log 2>&1 &
i=0; until test -s /lab/mirror/ca.pem; do i=$((i+1)); test "$i" -lt 30 || { cat /lab/mirror.log; exit 1; }; sleep 1; done
cat /root/.ssh/id_rsa.pub`)
	if err != nil {
		return err
	}
	if err := u.put(operator, "/lab/repo/a/b/c/d/update-k0s-config.sh", 0o755, u.in.ApplyScript); err != nil {
		return err
	}
	for _, node := range u.nodes {
		if _, err := u.shArgs(u.lab.Node(node.Name), time.Minute, `user=`+upgradeOperatorUser+`
id "$user" >/dev/null 2>&1 || useradd -m -s /bin/bash "$user"
printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$user" > /etc/sudoers.d/90-lab-operator; chmod 0440 /etc/sudoers.d/90-lab-operator
install -d -m 0700 -o "$user" -g "$user" "/home/$user/.ssh"
printf '%s\n' "$1" > "/home/$user/.ssh/authorized_keys"; chown "$user:$user" "/home/$user/.ssh/authorized_keys"; chmod 0600 "/home/$user/.ssh/authorized_keys"
systemctl is-active ssh >/dev/null || systemctl enable --now ssh`, "operator-key", strings.TrimSpace(key)); err != nil {
			return err
		}
	}
	return nil
}

// sh with positional arguments.
func (u *upgradeLab) shArgs(node *client.Node, timeout time.Duration, script string, args ...string) (string, error) {
	return u.try(node, timeout, append([]string{"sh", "-ec", script}, args...)...)
}

// windowsDownloads points the installers' download hosts at the operator's
// mirror and trusts its authority. Nothing else about the node changes.
func (u *upgradeLab) windowsDownloads() error {
	ca, err := u.sh(u.lab.Node("operator"), time.Minute, "cat /lab/mirror/ca.pem; ls /stage/mirror")
	if err != nil {
		return err
	}
	parts := strings.SplitN(ca, "-----END CERTIFICATE-----", 2)
	if len(parts) != 2 {
		return fmt.Errorf("mirror authority not readable: %q", ca)
	}
	hosts := strings.Fields(parts[1])
	if err := u.put(u.windows, upgradeDeployDir+`\mirror-ca.pem`, 0o600, []byte(parts[0]+"-----END CERTIFICATE-----\n")); err != nil {
		return err
	}
	var entries []string
	for _, host := range hosts {
		entries = append(entries, upgradeOperatorAddress+" "+host)
	}
	_, err = u.ps(2*time.Minute, `certutil.exe -addstore -f Root `+upgradeDeployDir+`\mirror-ca.pem | Out-Null; if($LASTEXITCODE -ne 0){throw 'cannot trust the mirror authority'}
$path="$env:SystemRoot\System32\drivers\etc\hosts"; $keep=@(Get-Content $path | Where-Object { $_ -notmatch '# lab mirror$' })
$add='`+strings.Join(entries, "|")+`'.Split('|') | ForEach-Object { "$_ # lab mirror" }
[IO.File]::WriteAllLines($path,[string[]]($keep+$add)); Clear-DnsClientCache`)
	return err
}

// runApply applies a stack's cluster document with the operator's own script:
// k0sctl apply without draining, then a k0s restart on every host.
func (u *upgradeLab) runApply(stack upgradeStack, deltas upgradeDeltas, evidence string) error {
	document, err := upgradeClusterDocument(stack, u.nodes, deltas, "/stage")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(evidence, "k0sctl.yaml"), document, 0o600); err != nil {
		return err
	}
	operator := u.lab.Node("operator")
	if err := u.put(operator, "/lab/repo/a/b/c/d/k0sctl.yaml", 0o600, document); err != nil {
		return err
	}
	out, err := u.sh(operator, 40*time.Minute, `cd /lab/repo/a/b/c/d && SSH_KNOWN_HOSTS=/dev/null DISABLE_TELEMETRY=true DISABLE_UPGRADE_CHECK=true bash ./update-k0s-config.sh 2>&1`)
	_ = os.WriteFile(filepath.Join(evidence, "apply.log"), []byte(out), 0o600)
	if err != nil {
		return fmt.Errorf("operator apply script: %w", err)
	}
	return nil
}

// adapterApply installs a stack's Windows Calico resources with that stack's
// released adapter binary.
func (u *upgradeLab) adapterApply(stack upgradeStack) error {
	adapter := stack.Set.Components["calicoWindowsAdapter"]
	data, err := os.ReadFile(filepath.Join(u.in.OperatorDir, adapter.File))
	if err != nil {
		return err
	}
	path := "/usr/local/bin/" + adapter.File
	if err := u.put(u.linux, path, 0o755, data); err != nil {
		return err
	}
	args := []string{path, "--node-image=" + stack.Release.CalicoWindowsNode.Reference, "--api-host=" + u.nodes[0].IPv4, "--api-port=6443", "--service-cidr=10.96.0.0/12",
		"--dns-address=10.96.0.10", "--autodetection-method=can-reach=" + u.nodes[0].IPv4, "--offline", "--ipv6-autodetection-method=" + qualificationIPv6Autodetection}
	rendered, err := u.try(u.linux, time.Minute, append(args, "--mode=render")...)
	if err != nil {
		return err
	}
	_, err = u.try(u.linux, 5*time.Minute, append(args, "--mode=apply", "--kubeconfig=/var/lib/k0s/pki/admin.conf", "--timeout=3m", "--approve-sha256="+upgradeSHA256(bytes.TrimSpace([]byte(rendered))))...)
	return err
}

// health runs the existing all-pairs matrix against freshly created probe
// pods and removes them again: a bare pod would block the next node drain.
func (u *upgradeLab) health(name string, external bool) error {
	if err := u.apply(networkProbeObjects(networkProbeWindowsImage)...); err != nil {
		return err
	}
	defer func() {
		_, _ = u.kubectl(2*time.Minute, "delete", "pod", "hc-linux", "hc-windows", "--wait=true", "--ignore-not-found")
	}()
	if err := u.until(8*time.Minute, func() error {
		_, err := u.kubectl(30*time.Second, "wait", "--for=condition=Ready", "pod/hc-linux", "pod/hc-windows", "--timeout=10s")
		return err
	}); err != nil {
		return err
	}
	if out, err := u.ps(time.Minute, windowsServiceRouteAssert); err != nil {
		return err
	} else {
		u.t.Logf("%s: %s", name, strings.TrimSpace(out))
	}
	args := []string{"bash", "/usr/local/bin/calico-health-check", "--existing", "--namespace", "default", "--ipv4-only", "--skip-inbound"}
	count := 12
	if !external {
		args = append(args, "--skip-external")
		count = 10
	}
	out, err := u.try(u.linux, 4*time.Minute, append(args, "linux", "windows")...)
	u.t.Logf("%s health matrix:\n%s", name, out)
	if err != nil || !strings.Contains(out, fmt.Sprintf("Total: %d  Pass: %d  Fail: 0", count, count)) {
		return fmt.Errorf("%s health matrix failed: %v", name, err)
	}
	if !external {
		return nil
	}
	return u.torRoutes()
}

// torRoutes requires the ToR's BGP routes to the probe pods through their
// owning nodes, and reachability from the WAN side through them.
func (u *upgradeLab) torRoutes() (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("ToR routes: %v", r)
		}
	}()
	verifyVyOSRoutes(u.t, true, func(node string, args ...string) []byte {
		out, err := u.try(u.lab.Node(node), 30*time.Second, args...)
		if err != nil {
			panic(err)
		}
		return []byte(out)
	})
	return nil
}

// identities records what must be compared across a procedure: every pod's
// UID, node, restart count and container IDs.
func (u *upgradeLab) identities() (map[string]string, error) {
	out, err := u.kubectl(time.Minute, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	var pods v1.PodList
	if err := json.Unmarshal([]byte(out), &pods); err != nil {
		return nil, err
	}
	result := map[string]string{}
	for _, pod := range pods.Items {
		var containers []string
		for _, status := range pod.Status.ContainerStatuses {
			containers = append(containers, fmt.Sprintf("%s=%s restarts=%d image=%s", status.Name, status.ContainerID, status.RestartCount, status.ImageID))
		}
		result[pod.Namespace+"/"+pod.Name] = fmt.Sprintf("uid=%s node=%s %s", pod.UID, pod.Spec.NodeName, strings.Join(containers, " "))
	}
	return result, nil
}

func writeIdentities(path string, identities map[string]string) error {
	var lines []string
	for name, value := range identities {
		lines = append(lines, name+" "+value)
	}
	sort.Strings(lines)
	return os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// collect saves the cluster's and the Windows node's state after a phase.
func (u *upgradeLab) collect(_ context.Context, evidence string) error {
	var errs []error
	out, err := u.sh(u.linux, 90*time.Second, `k0s version; k0s kubectl --request-timeout=20s get nodes -o wide; k0s kubectl --request-timeout=20s get pods -A -o wide
k0s kubectl --request-timeout=20s get ds,deploy,sts -A -o wide; k0s kubectl --request-timeout=20s get events -A --sort-by=.lastTimestamp | tail -80`)
	errs = append(errs, err, os.WriteFile(filepath.Join(evidence, "cluster.txt"), []byte(out), 0o600))
	out, err = u.ps(90*time.Second, `Get-Service containerd,kubelet -ErrorAction SilentlyContinue | Format-Table -AutoSize Name,Status,StartType | Out-String -Width 200
(Get-CimInstance Win32_Service -Filter "Name='containerd'").PathName; if(Test-Path C:\k\kubelet.exe){& C:\k\kubelet.exe --version}
Get-NetRoute -AddressFamily IPv4 | Format-Table -AutoSize | Out-String -Width 200; if(Get-Command Get-HnsNetwork -ErrorAction SilentlyContinue){Get-HnsNetwork | Select-Object Name,Type,ID | Format-Table -AutoSize | Out-String -Width 200; (Get-HnsEndpoint | Measure-Object).Count}`)
	errs = append(errs, err, os.WriteFile(filepath.Join(evidence, "windows.txt"), []byte(out), 0o600))
	return errors.Join(errs...)
}

// samples reads every probe loop's file back over the control channel.
func (u *upgradeLab) samples() ([]probe.Sample, error) {
	var all []probe.Sample
	read := func(node *client.Node, argv ...string) error {
		out, err := u.try(node, 2*time.Minute, argv...)
		if err != nil {
			return err
		}
		var cleaned strings.Builder
		for _, line := range strings.Split(strings.ReplaceAll(out, "\x00", ""), "\n") {
			if idx := strings.LastIndex(line, `{"t":"`); idx > 0 {
				line = line[idx:]
			}
			cleaned.WriteString(line)
			cleaned.WriteByte('\n')
		}
		parsed, err := probe.Parse(strings.NewReader(cleaned.String()))
		all = append(all, parsed...)
		return err
	}
	for _, node := range u.nodes {
		if err := read(u.lab.Node(node.Name), "sh", "-ec", "cat "+upgradeProbeDirUnix+"/*.jsonl"); err != nil {
			return all, err
		}
	}
	// One file at a time: the whole set can exceed one guest-agent reply.
	names, err := u.ps(time.Minute, `(Get-ChildItem `+upgradeProbeDirWin+` -Filter *.jsonl).Name -join ' '`)
	if err != nil {
		return all, err
	}
	for _, name := range strings.Fields(names) {
		if err := read(u.windows, "cmd.exe", "/c", "type", upgradeProbeDirWin+`\`+name); err != nil {
			return all, err
		}
	}
	return all, nil
}

func (u *upgradeLab) report(evidence string) (probe.Report, error) {
	samples, err := u.samples()
	if err != nil && len(samples) == 0 {
		return probe.Report{}, err
	}
	report := probe.Outages(samples, u.marks, 20*time.Second)
	data, jsonErr := json.MarshalIndent(report, "", "  ")
	return report, errors.Join(err, jsonErr, os.WriteFile(filepath.Join(evidence, "outages.json"), data, 0o600), os.WriteFile(filepath.Join(evidence, "outages.txt"), []byte(report.Text()), 0o600))
}

// quiet requires that no path failed while a phase that changes nothing ran.
func quiet(report probe.Report, start, end time.Time) error {
	outages, _ := report.Within(start, end)
	if len(outages) == 0 {
		return nil
	}
	var lines []string
	for _, o := range outages {
		lines = append(lines, fmt.Sprintf("%s->%s %s for %s", o.Source, o.Path, o.Start.Format(time.RFC3339), o.Duration))
	}
	return fmt.Errorf("traffic failed while nothing was being changed: %s", strings.Join(lines, "; "))
}

// windowsCtr runs ctr from the directory the containerd service runs from.
const windowsCtr = `$svc=(Get-CimInstance Win32_Service -Filter "Name='containerd'").PathName; $exe=[regex]::Match($svc,'^"([^"]+)"').Groups[1].Value; $ctr=Join-Path (Split-Path $exe) 'ctr.exe'; `

// TestLiveK0sWindowsUpgrade upgrades a running mixed cluster in place.
func TestLiveK0sWindowsUpgrade(t *testing.T) {
	if os.Getenv("LABCONTAINERS_UPGRADE") != "1" {
		t.Skip("explicit in-place upgrade qualification required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Hour)
	defer cancel()
	in, err := readUpgradeInputs(ctx, os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyUpgradeMedia(in.Media, os.Getenv("LABCONTAINERS_CALICO_MEDIA_SHA256")); err != nil {
		t.Fatal(err)
	}
	workload, workloadArgs, err := readKubernetesWorkload(os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD"), os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SHA256"), os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_ARGS"), os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SUCCESS"))
	if err != nil {
		t.Fatal(err)
	}
	failureRetainFor, err := qualificationRetention(os.Getenv("LABCONTAINERS_RETAIN_ON_FAILURE_TTL"))
	if err != nil {
		t.Fatal(err)
	}
	stateDir, err := qualificationStateDir(os.Getenv("LABCONTAINERS_STATE_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	images := map[string]string{}
	for _, key := range []string{"LABCONTAINERS_VM_IMAGE", "LABCONTAINERS_WINDOWS_IMAGE", "LABCONTAINERS_VYOS_IMAGE", "LABCONTAINERS_WAN_IMAGE", "LABCONTAINERS_WAN_SUBNET"} {
		if images[key] = os.Getenv(key); images[key] == "" {
			t.Fatalf("%s must be explicit", key)
		}
	}
	changes := components.Diff(in.From.Set, in.To.Set)
	for _, change := range changes {
		t.Logf("transition %s: %s -> %s", change.Name, change.Was, change.Becomes)
	}
	if err := os.MkdirAll(in.Evidence, 0o700); err != nil {
		t.Fatal(err)
	}
	transition, _ := json.MarshalIndent(map[string]any{"from": in.From.Set.Name, "to": in.To.Set.Name, "changes": changes}, "", "  ")
	if err := os.WriteFile(filepath.Join(in.Evidence, "transition.json"), transition, 0o600); err != nil {
		t.Fatal(err)
	}

	restored := false
	if in.Checkpoint != "" {
		manifest, err := checkpoint.Read(in.Checkpoint)
		switch {
		case err == nil:
			if manifest.Labels["set"] != in.From.Set.Name || manifest.Labels["controllers"] != fmt.Sprint(in.Controllers) {
				t.Fatalf("checkpoint %s holds %v, not %s with %d controllers", in.Checkpoint, manifest.Labels, in.From.Set.Name, in.Controllers)
			}
			restored = true
		case !errors.Is(err, checkpoint.ErrNone):
			t.Fatal(err)
		}
	}

	c, err := client.Launch(ctx, client.Options{LabdPath: os.Getenv("LABCONTAINERS_LABD"), StateDir: stateDir})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			t.Errorf("close: %v", err)
		}
	}()
	nodes := upgradeLinuxNodes(in.Controllers)
	vm := func(image string) *types.NodeDefinition {
		return &types.NodeDefinition{Kind: "generic_vm", Image: image, NetworkMode: "none", ImagePullPolicy: "Never",
			Binds: []string{in.Media + ":/qualification.iso:ro"}, Env: map[string]string{
				"QEMU_MEMORY": "8192", "QEMU_SMP": "4",
				"QEMU_ADDITIONAL_ARGS": "-drive file=/qualification.iso,format=raw,media=cdrom,readonly=on",
			}}
	}
	topology, ports, wanPort := upgradeTopology(nodes, vm, images["LABCONTAINERS_VM_IMAGE"], images["LABCONTAINERS_WINDOWS_IMAGE"], images["LABCONTAINERS_VYOS_IMAGE"], images["LABCONTAINERS_WAN_IMAGE"], in.OperatorDir, images["LABCONTAINERS_WAN_SUBNET"])
	source, err := clab.Source(topology)
	if err != nil {
		t.Fatal(err)
	}
	lab, err := c.Start(ctx, &labv1.LabSpec{Topology: source, AllowExternalAccess: true, Nodes: upgradeNodeExtensions(nodes), ArtifactDirectory: filepath.Join(in.Evidence, "session")}, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	// The run has no fixed length; its lease lasts as long as it does.
	lease, err := lab.HoldLease(ctx, 30*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	t.Logf("session=%s socket=%s state=%s evidence=%s", lab.ID(), c.Socket(), c.StateDirectory(), in.Evidence)
	u := &upgradeLab{t: t, ctx: ctx, c: c, lab: lab, in: in, nodes: nodes, ports: ports, wanPort: wanPort, linux: lab.Node("linux"), windows: lab.Node("windows")}
	vms := append(u.linuxNames(), "windows", "tor")
	defer func() {
		if !t.Failed() || failureRetainFor == 0 {
			return
		}
		err := retainFailedQualification(func() error {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			return lab.Keep(ctx, failureRetainFor)
		}, func(name string) error {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return lab.Node(name).PowerOff(ctx)
		}, topology.Topology.Nodes)
		if err != nil {
			t.Errorf("retain/power off failed lab: %v", err)
		} else {
			t.Logf("failed lab retained powered off: session=%s socket=%s state=%s ttl=%s", lab.ID(), c.Socket(), c.StateDirectory(), failureRetainFor)
		}
	}()

	from, to := in.From.Set.Components, in.To.Set.Components
	winImage := networkProbeWindowsImage
	media := `$media=(Get-Volume -FileSystemLabel LCQUAL).DriveLetter+':\'; `
	transaction := func(side string) (winprovision.RuntimeTransaction, error) {
		script, err := u.script(side, "containerd_transaction.ps1")
		return winprovision.RuntimeTransaction{Script: script, Path: upgradeDeployDir + `\containerd_transaction.ps1`}, err
	}
	kubelet := func(side string, set map[string]components.Component) (winprovision.Kubelet, error) {
		prepare, err := u.script(side, "PrepareNode.ps1")
		if err != nil {
			return winprovision.Kubelet{}, err
		}
		start, err := u.script(side, "StartKubelet.ps1")
		if err != nil {
			return winprovision.Kubelet{}, err
		}
		start, err = siteKubeletScript(start, "10.96.0.10", "192.0.2")
		return winprovision.Kubelet{PrepareNode: prepare, StartKubelet: start, Version: set["windowsKubelet"].Version}, err
	}
	// download fetches a runtime archive the way the rollout does: from its
	// release URL, checked against the pinned digest, before anything stops.
	download := func(c components.Component) (string, error) {
		archive := upgradeDeployDir + `\containerd-` + c.Version + `.tar.gz`
		_, err := u.ps(10*time.Minute, `New-Item -ItemType Directory -Force `+upgradeDeployDir+` | Out-Null; curl.exe --fail --silent --show-error -Lo '`+archive+`' '`+c.URL+`'; if($LASTEXITCODE -ne 0){throw 'runtime archive download failed'}
if((Get-FileHash -LiteralPath '`+archive+`' -Algorithm SHA256).Hash.ToLowerInvariant() -ne '`+c.SHA256+`'){throw 'runtime archive checksum mismatch'}`)
		return archive, err
	}
	reboot := func() error {
		boot, err := u.ps(time.Minute, `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks`)
		if err != nil {
			return err
		}
		if _, err := u.ps(time.Minute, `shutdown.exe /r /t 2; if($LASTEXITCODE -ne 0){throw 'reboot request failed'}`); err != nil {
			return err
		}
		return u.until(8*time.Minute, func() error {
			_, err := u.ps(30*time.Second, fmt.Sprintf(`$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks; if($boot -eq %s){throw 'waiting for new guest boot'}`, strings.TrimSpace(boot)))
			return err
		})
	}
	importWindows := func(ctr string, noUnpack bool, archives ...string) error {
		images := runtimeimages.Images{Command: []string{ctr, "--namespace", "k8s.io"}, Snapshotter: "windows", LocalImport: !noUnpack}
		ctx, done := context.WithTimeout(ctx, 25*time.Minute)
		defer done()
		return images.Import(ctx, u.windows.Commands(), archives, noUnpack)
	}
	applyManifests := func(evidence, label string) error {
		if in.ManifestsDir == "" {
			return nil
		}
		files, err := filepath.Glob(filepath.Join(in.ManifestsDir, "*.yaml"))
		if err != nil || len(files) == 0 {
			return fmt.Errorf("no manifests in %s: %v", in.ManifestsDir, err)
		}
		sort.Strings(files)
		var log strings.Builder
		for _, file := range files {
			data, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			applyCtx, done := context.WithTimeout(ctx, 2*time.Minute)
			// Server-side apply with forced ownership, as a GitOps controller does.
			out, err := u.linux.Commands().Pipe(applyCtx, bytes.NewReader(data), "k0s", "kubectl", "apply", "--server-side", "--force-conflicts", "--field-manager=gitops", "-f", "-")
			done()
			fmt.Fprintf(&log, "== %s\n%s\n", filepath.Base(file), out)
			if err != nil {
				_ = os.WriteFile(filepath.Join(evidence, label+".log"), []byte(log.String()), 0o600)
				return fmt.Errorf("apply %s: %s: %w", filepath.Base(file), out, err)
			}
		}
		return os.WriteFile(filepath.Join(evidence, label+".log"), []byte(log.String()), 0o600)
	}
	crdState := func() (string, error) {
		return u.kubectl(time.Minute, "get", "crd", "ippools.crd.projectcalico.org", "felixconfigurations.crd.projectcalico.org", "-o",
			`jsonpath={range .items[*]}{.metadata.name} generation={.metadata.generation} statusSubresource={.spec.versions[0].subresources.status} fallthroughMasq={.spec.versions[0].schema.openAPIV3Schema.properties.spec.properties.ipv6ServiceFallthroughMasqCIDR.type}{"\n"}{end}`)
	}
	soak := func(name string, rounds int, pause time.Duration) error {
		for round := 1; round <= rounds; round++ {
			if err := u.health(fmt.Sprintf("%s round %d", name, round), true); err != nil {
				return err
			}
			if round < rounds {
				time.Sleep(pause)
			}
		}
		return nil
	}
	waitWorkloads := func(within time.Duration) error {
		return u.until(within, func() error {
			if _, err := u.kubectl(30*time.Second, "wait", "--for=condition=Ready", "pod/web-linux-0", "pod/web-windows-0", "--timeout=10s"); err != nil {
				return err
			}
			for _, ds := range append(u.linuxNames(), "windows") {
				if _, err := u.kubectl(30*time.Second, "rollout", "status", "daemonset/probe-"+ds, "--timeout=10s"); err != nil {
					return err
				}
			}
			return nil
		})
	}
	systemReady := func(within time.Duration) error {
		return u.until(within, func() error {
			for _, workload := range []string{"daemonset/calico-node", "daemonset/kube-proxy", "daemonset/calico-node-windows", "daemonset/kube-proxy-windows", "deployment/calico-kube-controllers", "deployment/coredns"} {
				if _, err := u.kubectl(30*time.Second, "rollout", "status", "-n", "kube-system", workload, "--timeout=10s"); err != nil {
					return err
				}
			}
			return nil
		})
	}

	install := func(_ context.Context, evidence string) error {
		// Linux hosts: state disk, addressing, media and the FROM images where
		// k0s imports them from. A registry does this for a connected cluster.
		for _, node := range u.nodes {
			guest := lab.Node(node.Name)
			if err := u.until(4*time.Minute, func() error {
				_, err := u.sh(guest, 20*time.Second, "test -b /dev/disk/by-label/LCQUAL && test -b /dev/disk/by-id/virtio-lc-k0s-state")
				return err
			}); err != nil {
				return err
			}
			if out, err := u.shArgs(guest, 3*time.Minute, controllerDiskScript, "controller-disk", "/var/lib/k0s", "/etc/fstab"); err != nil {
				return fmt.Errorf("%s: %s", err, out)
			}
			mac, err := u.sh(guest, time.Minute, `iface=$(for p in /sys/class/net/*; do test ! -e "$p/device" || basename "$p"; done); test "$(printf '%s\n' "$iface" | wc -l)" = 1; cat /sys/class/net/"$iface"/address`)
			if err != nil {
				return err
			}
			for path, body := range map[string]string{
				"/etc/systemd/network/05-qualification.network":                          upgradeLinuxNetwork(strings.TrimSpace(mac), node),
				"/etc/systemd/system/mnt-qualification.mount":                            qualificationMediaMount,
				"/etc/systemd/system/k0scontroller.service.d/qualification-network.conf": "[Unit]\nWants=network-online.target mnt-qualification.mount\nAfter=network-online.target mnt-qualification.mount\n",
			} {
				if _, err := u.sh(guest, time.Minute, "mkdir -p "+filepath.Dir(path)); err != nil {
					return err
				}
				if err := u.put(guest, path, 0o644, []byte(body)); err != nil {
					return err
				}
			}
			if _, err := u.sh(guest, 10*time.Minute, controllerDiskMountedScript+`
hostnamectl set-hostname `+node.Name+`
sysctl -w net.ipv6.conf.all.forwarding=1
systemctl daemon-reload
systemctl enable systemd-networkd-wait-online.service mnt-qualification.mount
systemctl enable --now systemd-networkd
networkctl reload
mkdir -p /mnt/qualification /var/lib/k0s/images
mountpoint -q /mnt/qualification || mount -o ro /dev/disk/by-label/LCQUAL /mnt/qualification
i=0; until ip -4 addr show | grep -q '`+node.IPv4+`/24'; do i=$((i+1)); test "$i" -lt 30; sleep 1; done
ip route get 1.1.1.1
cp /mnt/qualification/from/linux-*.tar /mnt/qualification/linux-pause.tar /mnt/qualification/linux-workload.tar /var/lib/k0s/images/
sync`); err != nil {
				return err
			}
		}
		tor := lab.Node("tor")
		if err := u.until(6*time.Minute, func() error {
			_, err := u.sh(tor, 20*time.Second, fmt.Sprintf(`test "$(. /etc/os-release; echo "$ID")" = vyos && printf '%%s  /usr/share/vyos/templates/load-balancing/nftables-wlb.j2\n' %s | sha256sum -c -`, qualificationVyOSWLBTemplateSHA256))
			return err
		}); err != nil {
			return err
		}
		names, err := network.InterfaceNames(ctx, tor.Commands(), u.ports...)
		if err != nil {
			return err
		}
		if err := vyos.Apply(ctx, tor.Commands(), upgradeToRConfiguration(names, u.nodes)); err != nil {
			return err
		}
		if err := u.operatorAccess(); err != nil {
			return err
		}

		// Windows host: identity, features and addressing. The deployment's
		// scripts expect the service manager a package manager installs.
		if err := u.until(8*time.Minute, func() error {
			_, err := u.ps(20*time.Second, `if (!(Get-Volume -FileSystemLabel LCQUAL -ErrorAction SilentlyContinue)) { throw 'media unavailable' }`)
			return err
		}); err != nil {
			return err
		}
		if _, err := u.ps(2*time.Minute, fmt.Sprintf(`Set-TimeZone -Id UTC; Set-Date -Date ([DateTime]::Parse('%s').ToLocalTime()) | Out-Null
New-NetFirewallRule -Name LabQualificationKubelet -DisplayName LabQualificationKubelet -Direction Inbound -Action Allow -Protocol TCP -LocalPort 10250 | Out-Null
New-NetFirewallRule -Name LabQualificationNodePort -DisplayName LabQualificationNodePort -Direction Inbound -Action Allow -Protocol TCP -LocalPort 30000-32767 | Out-Null
`+media+`New-Item -ItemType Directory -Force C:\ProgramData\chocolatey\bin,`+upgradeDeployDir+`,C:\LabQualification | Out-Null; Copy-Item ($media+'nssm.exe') C:\ProgramData\chocolatey\bin\nssm.exe
$p=[Environment]::GetEnvironmentVariable('Path','Machine'); if($p -notlike '*chocolatey\bin*'){[Environment]::SetEnvironmentVariable('Path',$p+';C:\ProgramData\chocolatey\bin','Machine')}
if($env:COMPUTERNAME -ne 'WINDOWS'){Rename-Computer -NewName windows -Force | Out-Null}`, time.Now().UTC().Format(time.RFC3339))); err != nil {
			return err
		}
		if err := winprovision.ConfigureUnattendedRecovery(ctx, u.windows); err != nil {
			return err
		}
		if err := reboot(); err != nil {
			return err
		}
		if err := winprovision.EnsureFeatures(ctx, u.windows, winprovision.FeatureOptions{Names: []string{"Containers"}, AllowReboot: true}); err != nil {
			return err
		}
		if err := u.put(u.windows, `C:\rras-prerequisites.ps1`, 0o600, rrasPrerequisites); err != nil {
			return err
		}
		if err := prepareRRAS(func(mode string) (string, error) {
			return u.try(u.windows, 8*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-File", `C:\rras-prerequisites.ps1`, "-Mode", mode)
		}, reboot); err != nil {
			return err
		}
		if _, err := u.ps(2*time.Minute, `if($env:COMPUTERNAME -ne 'WINDOWS'){throw "computer name is $env:COMPUTERNAME"}; if(-not (Get-Command nssm -ErrorAction SilentlyContinue)){throw 'service manager is not on the path'}
$n=@(Get-NetAdapter -Physical); if($n.Count -ne 1){throw 'expected one NIC'}; Set-NetIPInterface -InterfaceIndex $n[0].ifIndex -AddressFamily IPv4 -Dhcp Disabled
New-NetIPAddress -InterfaceIndex $n[0].ifIndex -IPAddress `+upgradeWindowsAddress+` -PrefixLength 24 | Out-Null
New-NetIPAddress -InterfaceIndex $n[0].ifIndex -IPAddress fd00:10::20 -PrefixLength 64 -AddressFamily IPv6 | Out-Null; Set-NetIPInterface -InterfaceIndex $n[0].ifIndex -AddressFamily IPv6 -Forwarding Enabled
New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $n[0].ifIndex -NextHop 192.0.2.1 | Out-Null
Set-Service -Name iphlpsvc -StartupType Automatic; Start-Service iphlpsvc
netsh interface portproxy add v4tov4 listenaddress=127.0.0.1 listenport=7443 connectaddress=`+u.nodes[0].IPv4+` connectport=6443 | Out-Null
netsh interface portproxy add v6tov4 listenaddress=::1 listenport=7443 connectaddress=`+u.nodes[0].IPv4+` connectport=6443 | Out-Null`); err != nil {
			return err
		}
		if err := u.windowsDownloads(); err != nil {
			return err
		}

		// The control plane and Linux workers, by the operator's apply script.
		if err := u.runApply(in.From, upgradeFromDeltas(), evidence); err != nil {
			return err
		}
		if err := u.until(5*time.Minute, func() error {
			_, err := u.kubectl(20*time.Second, "get", "--raw", "/readyz")
			return err
		}); err != nil {
			return err
		}
		health, err := os.ReadFile("ipv6-health-check.sh")
		if err != nil {
			return err
		}
		if err := u.put(u.linux, "/usr/local/bin/calico-health-check", 0o755, health); err != nil {
			return err
		}
		if err := u.put(u.linux, "/usr/local/bin/kubectl", 0o755, []byte("#!/bin/sh\nexec /usr/local/bin/k0s kubectl --request-timeout=15s \"$@\"\n")); err != nil {
			return err
		}
		if err := u.adapterApply(in.From); err != nil {
			return err
		}

		// Windows node: container runtime by the deployment's transaction,
		// kubelet by its node scripts, images where a registry would put them.
		if out, err := u.ps(time.Minute, windowsServiceRoute); err != nil {
			return err
		} else {
			t.Log(strings.TrimSpace(out))
		}
		tx, err := transaction("from")
		if err != nil {
			return err
		}
		archive, err := download(from["windowsContainerd"])
		if err != nil {
			return err
		}
		config, err := os.ReadFile(filepath.Join(in.ScriptsDir, "containerd-windows.toml"))
		if err != nil {
			return err
		}
		if _, err := u.ps(time.Minute, `if(Get-Service containerd -ErrorAction SilentlyContinue){throw 'unexpected existing runtime'}; New-Item -ItemType Directory -Force 'C:\Program Files\containerd' | Out-Null`); err != nil {
			return err
		}
		if err := u.put(u.windows, `C:\Program Files\containerd\config.toml`, 0o600, config); err != nil {
			return err
		}
		stage, err := tx.Stage(ctx, u.windows, archive, from["windowsContainerd"].SHA256, from["windowsContainerd"].Version)
		if err != nil {
			return err
		}
		if _, err := tx.Apply(ctx, u.windows, from["windowsContainerd"].SHA256, from["windowsContainerd"].Version, "-AllowFreshInstall"); err != nil {
			return err
		}
		drive, err := u.ps(time.Minute, `(Get-Volume -FileSystemLabel LCQUAL).DriveLetter`)
		if err != nil {
			return err
		}
		root := strings.TrimSpace(drive) + `:\`
		ctr := stage + `\bin\ctr.exe`
		// Both stacks' images: the upgrade pulls nothing in an isolated lab.
		if err := importWindows(ctr, true, root+`windows-pause.tar`, root+`from\windows-cni.tar`, root+`from\windows-node.tar`, root+`from\windows-proxy.tar`,
			root+`to\windows-cni.tar`, root+`to\windows-node.tar`, root+`to\windows-proxy.tar`, root+`windows-workload.tar`); err != nil {
			return err
		}
		if err := importWindows(ctr, false, root+`windows-workload.tar`); err != nil {
			return err
		}
		ready := runtimeimages.Images{Command: []string{ctr, "--namespace", "k8s.io"}, Snapshotter: "windows"}
		if err := ready.RequireReady(ctx, u.windows.Commands(), []string{winImage}); err != nil {
			return err
		}
		token, err := u.sh(u.linux, time.Minute, "k0s token create --role=worker --expiry=2h | base64 -d | gunzip")
		if err != nil {
			return err
		}
		node, err := kubelet("from", from)
		if err != nil {
			return err
		}
		if out, err := node.Join(ctx, u.windows, []byte(token)); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
		if err := u.nodesReady(10*time.Minute, from["kubernetes"].Version, from["windowsKubelet"].Version); err != nil {
			return err
		}
		if err := systemReady(10 * time.Minute); err != nil {
			return err
		}
		api := &kube.Client{Bastion: u.linux.Commands(), Kubectl: []string{"k0s", "kubectl"}, ControlPlanes: []string{u.nodes[0].IPv4}}
		if err := api.ApplyObjects(ctx, vyosBGPPeers(true)...); err != nil {
			return err
		}
		if out, err := u.ps(time.Minute, windowsServiceRouteAssert); err != nil {
			return err
		} else {
			t.Log(strings.TrimSpace(out))
		}

		// Long-lived workloads and the loops that measure them.
		if err := u.apply(upgradeWorkloads(winImage)...); err != nil {
			return err
		}
		if err := u.until(10*time.Minute, func() error {
			_, err := u.kubectl(30*time.Second, "wait", "--for=condition=Ready", "pod/web-linux-0", "pod/web-windows-0", "--timeout=10s")
			return err
		}); err != nil {
			return err
		}
		clusterIPs := map[string]string{}
		for _, service := range []string{"web-linux-svc", "web-windows-svc"} {
			ip, err := u.kubectl(time.Minute, "get", "service", service, "-o", "jsonpath={.spec.clusterIP}")
			if err != nil || strings.TrimSpace(ip) == "" {
				return fmt.Errorf("service %s has no cluster IP: %v", service, err)
			}
			clusterIPs[service] = strings.TrimSpace(ip)
		}
		clients, err := upgradeProbeClients(u.nodes, winImage, upgradeProbeTargets(clusterIPs, u.nodes[0].IPv4))
		if err != nil {
			return err
		}
		if err := u.apply(clients...); err != nil {
			return err
		}
		if err := waitWorkloads(12 * time.Minute); err != nil {
			return err
		}
		// Stage the TO images on the Linux hosts as well.
		for _, node := range u.nodes {
			if _, err := u.sh(lab.Node(node.Name), 10*time.Minute, `for f in /mnt/qualification/to/linux-*.tar; do cp "$f" "/var/lib/k0s/images/to-$(basename "$f")"; done; sync`); err != nil {
				return err
			}
		}
		return u.health("FROM install", true)
	}

	// cycle powers every VM off, runs between, and starts them again.
	cycle := func(between func() error) error {
		for _, name := range vms {
			guest := lab.Node(name)
			if name != "tor" {
				if name == "windows" {
					_, _ = u.ps(time.Minute, `Write-VolumeCache C`)
				} else {
					_, _ = u.sh(guest, time.Minute, "sync")
				}
			}
			if err := guest.PowerOff(ctx); err != nil {
				return err
			}
		}
		if err := between(); err != nil {
			return err
		}
		// The router first, then the control plane, then Windows.
		for _, name := range append([]string{"tor"}, vms[:len(vms)-1]...) {
			if err := lab.Node(name).Start(ctx); err != nil {
				return err
			}
		}
		if err := u.until(6*time.Minute, func() error {
			_, err := u.sh(lab.Node("tor"), 20*time.Second, `test "$(systemctl show -P SubState vyos-router.service)" = exited && test "$(systemctl show -P Result vyos-router.service)" = success`)
			return err
		}); err != nil {
			return fmt.Errorf("tor router ready after cycle: %w", err)
		}
		for _, node := range u.nodes {
			guest := lab.Node(node.Name)
			if err := u.until(8*time.Minute, func() error {
				bootID, err := u.sh(guest, 20*time.Second, "cat /proc/sys/kernel/random/boot_id")
				if err != nil {
					return err
				}
				n, err := u.nodeObject(node.Name)
				if err != nil {
					return err
				}
				if !strings.EqualFold(strings.TrimSpace(bootID), strings.TrimSpace(n.Status.NodeInfo.BootID)) {
					return fmt.Errorf("node %s bootID=%s, guest=%s", node.Name, n.Status.NodeInfo.BootID, strings.TrimSpace(bootID))
				}
				return nil
			}); err != nil {
				return fmt.Errorf("linux node %s reboot reconciliation: %w", node.Name, err)
			}
		}
		if err := u.until(12*time.Minute, func() error {
			_, err := u.ps(30*time.Second, `if(!(Get-CimInstance Win32_Process -Filter "Name='calico-node.exe' AND CommandLine LIKE '%-complete-startup%'")){throw 'calico-node -complete-startup not running yet'}
if((Get-Service RemoteAccess).Status -ne 'Running'){throw 'RemoteAccess not running'}
$peers=@(Get-BgpPeer | Where-Object { $_.ConnectivityStatus -eq 'Connected' })
if($peers.Count -lt 4){throw "connected BGP peers=$($peers.Count), want 4"}`)
			return err
		}); err != nil {
			return fmt.Errorf("windows calico/BGP reboot reconciliation: %w", err)
		}
		if err := u.nodesReady(20*time.Minute, from["kubernetes"].Version, from["windowsKubelet"].Version); err != nil {
			return err
		}
		if err := systemReady(15 * time.Minute); err != nil {
			return err
		}
		if _, err := u.kubectl(2*time.Minute, "delete", "pod", "web-windows-0", "--wait=true", "--ignore-not-found"); err != nil {
			return err
		}
		if _, err := u.kubectl(2*time.Minute, "delete", "pod", "-l", "app=probe-windows", "--wait=true", "--ignore-not-found"); err != nil {
			return err
		}
		if err := waitWorkloads(15 * time.Minute); err != nil {
			return err
		}
		for _, node := range u.nodes {
			if _, err := u.sh(lab.Node(node.Name), time.Minute, "rm -f "+upgradeProbeDirUnix+"/*.jsonl"); err != nil {
				return err
			}
		}
		if _, err := u.ps(time.Minute, `Get-ChildItem `+upgradeProbeDirWin+` -Filter *.jsonl -ErrorAction SilentlyContinue | ForEach-Object { for($i=0;$i -lt 5;$i++){ try { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop; break } catch { Start-Sleep -Milliseconds 100 } } }`); err != nil {
			return err
		}
		time.Sleep(5 * time.Second)
		return nil
	}

	if restored {
		t.Logf("starting from checkpoint %s", in.Checkpoint)
		if err := cycle(func() error {
			saved, err := lab.Restore(ctx, in.Checkpoint)
			if err == nil {
				t.Logf("restored %d bytes for %d nodes", saved.GetSizeBytes(), len(saved.GetNodes()))
			}
			return err
		}); err != nil {
			t.Fatalf("restore checkpoint: %v", err)
		}
		if err := errors.Join(u.operatorAccess(), u.windowsDownloads()); err != nil {
			t.Fatal(err)
		}
	}

	var baselineStart, baselineEnd, soakStart, soakEnd time.Time
	var before map[string]string
	phases := []phase.Phase{
		{Name: "from-install", Provisioning: true, Run: install, Collect: u.collect},
		{Name: "checkpoint", Provisioning: true, Run: func(_ context.Context, evidence string) error {
			if in.Checkpoint == "" {
				return nil
			}
			return cycle(func() error {
				saved, err := lab.Checkpoint(ctx, in.Checkpoint, map[string]string{"set": in.From.Set.Name, "controllers": fmt.Sprint(in.Controllers)})
				if err != nil {
					return err
				}
				t.Logf("checkpoint %s: %d bytes for %d nodes", in.Checkpoint, saved.GetSizeBytes(), len(saved.GetNodes()))
				return os.WriteFile(filepath.Join(evidence, "checkpoint.txt"), []byte(fmt.Sprintf("%s %d bytes\n", in.Checkpoint, saved.GetSizeBytes())), 0o600)
			})
		}},
		{Name: "baseline", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			if err := u.health("baseline", true); err != nil {
				return err
			}
			// Probe pods come and go with every health round; measure a
			// stretch in which nothing does.
			baselineStart = time.Now().UTC()
			time.Sleep(90 * time.Second)
			baselineEnd = time.Now().UTC().Add(-5 * time.Second)
			report, err := u.report(evidence)
			if err != nil {
				return err
			}
			if len(report.Paths) != 8*(len(u.nodes)+1) {
				return fmt.Errorf("expected %d measured paths, found %d:\n%s", 8*(len(u.nodes)+1), len(report.Paths), report.Text())
			}
			if err := quiet(report, baselineStart, baselineEnd); err != nil {
				return err
			}
			before, err = u.identities()
			if err != nil {
				return err
			}
			return writeIdentities(filepath.Join(evidence, "pods-before.txt"), before)
		}},
		// A GitOps controller applies the new CRDs, roles and Windows Calico
		// image as soon as they are committed: before the control plane moves,
		// while Linux Calico and Kubernetes are still on the FROM set.
		{Name: "gitops-ahead-of-control-plane", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			state, err := crdState()
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(evidence, "crds-before.txt"), []byte(state), 0o600); err != nil {
				return err
			}
			if err := applyManifests(evidence, "manifests"); err != nil {
				return err
			}
			if state, err = crdState(); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(evidence, "crds-after.txt"), []byte(state), 0o600); err != nil {
				return err
			}
			if err := u.adapterApply(in.To); err != nil {
				return err
			}
			if image, err := u.kubectl(time.Minute, "get", "daemonset", "-n", "kube-system", "calico-node-windows", "-o", "jsonpath={.spec.template.spec.containers[*].image}"); err != nil || !strings.Contains(image, in.To.Release.CalicoWindowsNode.Reference) {
				return fmt.Errorf("Windows Calico DaemonSet is not on %s: %s (%v)", in.To.Release.CalicoWindowsNode.Reference, image, err)
			}
			if err := systemReady(10 * time.Minute); err != nil {
				return err
			}
			if err := soak("new CRDs and Windows Calico on the old control plane", 2, 2*time.Minute); err != nil {
				return err
			}
			// The old Linux components must keep working against the new CRDs.
			logs, err := u.sh(u.linux, 2*time.Minute, `k0s kubectl logs -n kube-system deployment/calico-kube-controllers --since=10m --tail=400 2>&1 | grep -Ei 'error|fail|forbidden|invalid' | tail -40 || true
echo ---; k0s kubectl logs -n kube-system daemonset/calico-node -c calico-node --since=10m --tail=2000 2>&1 | grep -Ei 'forbidden|invalid|is not valid|unknown field' | tail -40 || true
echo ---; k0s kubectl get ippools.crd.projectcalico.org -o yaml`)
			return errors.Join(err, os.WriteFile(filepath.Join(evidence, "old-components-on-new-crds.txt"), []byte(logs), 0o600))
		}},
		{Name: "control-plane-upgrade", Collect: u.collect, Timeout: 50 * time.Minute, Run: func(_ context.Context, evidence string) error {
			if err := u.runApply(in.To, upgradeToDeltas(), evidence); err != nil {
				return err
			}
			if err := u.until(10*time.Minute, func() error {
				_, err := u.kubectl(20*time.Second, "get", "--raw", "/readyz")
				return err
			}); err != nil {
				return err
			}
			if err := u.nodesReady(15*time.Minute, to["kubernetes"].Version, from["windowsKubelet"].Version); err != nil {
				return err
			}
			return systemReady(15 * time.Minute)
		}},
		{Name: "control-plane-verify", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			var failures []string
			check := func(what string, ok bool, detail string) {
				line := fmt.Sprintf("%-5v %s: %s", ok, what, strings.TrimSpace(detail))
				t.Log(line)
				if !ok {
					failures = append(failures, line)
				}
			}
			for _, name := range u.linuxNames() {
				node, err := u.nodeObject(name)
				if err != nil {
					return err
				}
				info := node.Status.NodeInfo
				check(name+" kubelet", info.KubeletVersion == "v"+to["kubernetes"].Version+"+k0s", info.KubeletVersion)
				check(name+" containerd", info.ContainerRuntimeVersion == "containerd://"+to["linuxContainerd"].Version, info.ContainerRuntimeVersion)
				guest := lab.Node(name)
				version, err := u.sh(guest, time.Minute, "k0s version; /var/lib/k0s/bin/etcd --version | head -n1")
				check(name+" k0s and etcd binaries", err == nil && strings.Contains(version, to["k0s"].Version) && strings.Contains(version, "etcd Version: "+to["etcd"].Version), version)
			}
			members, err := u.sh(u.linux, time.Minute, "k0s etcd member-list")
			count := 0
			for _, node := range u.nodes {
				if strings.Contains(members, node.IPv4) {
					count++
				}
			}
			check("etcd membership", err == nil && count == len(u.nodes), members)
			etcd, err := u.kubectl(time.Minute, "get", "--raw", "/readyz?verbose")
			check("API server readyz including etcd", err == nil && strings.Contains(etcd, "[+]etcd ok") && strings.Contains(etcd, "readyz check passed"), "")
			for _, node := range u.nodes {
				// The serving member's own report: its version, and the cluster
				// version every member has agreed to.
				etcdCurl := `curl -sS --max-time 10 --cacert /var/lib/k0s/pki/etcd/ca.crt --cert /var/lib/k0s/pki/apiserver-etcd-client.crt --key /var/lib/k0s/pki/apiserver-etcd-client.key https://127.0.0.1:2379`
				health, err := u.sh(lab.Node(node.Name), time.Minute, etcdCurl+`/version; echo; `+etcdCurl+`/health`)
				minor := to["etcd"].Version[:strings.LastIndex(to["etcd"].Version, ".")]
				check(node.Name+" etcd member", err == nil && strings.Contains(health, `"etcdserver":"`+to["etcd"].Version+`"`) && strings.Contains(health, `"etcdcluster":"`+minor+`.`) && strings.Contains(health, `"health":"true"`), health)
			}
			windows, err := u.nodeObject("windows")
			if err != nil {
				return err
			}
			check("windows kubelet still on the FROM version", windows.Status.NodeInfo.KubeletVersion == "v"+from["windowsKubelet"].Version, windows.Status.NodeInfo.KubeletVersion)
			check("windows containerd still on the FROM version", windows.Status.NodeInfo.ContainerRuntimeVersion == "containerd://"+from["windowsContainerd"].Version, windows.Status.NodeInfo.ContainerRuntimeVersion)
			running, err := u.kubectl(time.Minute, "get", "pods", "-n", "kube-system", "-o", `jsonpath={range .items[*]}{.metadata.name} {.spec.containers[*].image} {.status.containerStatuses[*].imageID}{"\n"}{end}`)
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(evidence, "kube-system-images.txt"), []byte(running), 0o600); err != nil {
				return err
			}
			release := in.To.Release
			for prefix, reference := range map[string]string{
				"calico-node-":             release.CalicoNode.Reference,
				"calico-kube-controllers-": release.CalicoControllers.Reference,
				"kube-proxy-":              release.KubeProxyLinux.Reference,
				"kube-proxy-windows-":      release.KubeProxyWindows.Reference,
				"calico-node-windows-":     release.CalicoWindowsNode.Reference,
				"coredns-":                 to["coreDNS"].Reference,
			} {
				digest := reference[strings.Index(reference, "@")+1:]
				found, wrong := 0, ""
				for _, line := range strings.Split(running, "\n") {
					name := strings.Fields(line + " x")[0]
					if !strings.HasPrefix(name, prefix) || (prefix == "calico-node-" && strings.HasPrefix(name, "calico-node-windows-")) || (prefix == "kube-proxy-" && strings.HasPrefix(name, "kube-proxy-windows-")) {
						continue
					}
					found++
					if !strings.Contains(line, digest) {
						wrong = line
					}
				}
				check("pods "+prefix+"* run "+reference, found > 0 && wrong == "", wrong)
			}
			bundled, err := u.kubectl(time.Minute, "get", "deploy,ds,pods", "-A", "-o", "name")
			check("no disabled bundled component is back", err == nil && !strings.Contains(bundled, "metrics-server") && !strings.Contains(bundled, "konnectivity"), "")
			after, err := u.identities()
			if err != nil {
				return err
			}
			if err := writeIdentities(filepath.Join(evidence, "pods-after.txt"), after); err != nil {
				return err
			}
			var survival strings.Builder
			for _, name := range []string{"default/web-linux-0", "default/web-windows-0"} {
				same := before[name] != "" && before[name] == after[name]
				fmt.Fprintf(&survival, "%s unchanged=%v\n  before %s\n  after  %s\n", name, same, before[name], after[name])
				check(name+" kept its pod UID across the control-plane upgrade", strings.Fields(before[name] + " missing-before")[0] == strings.Fields(after[name] + " missing-after")[0], "")
			}
			t.Log(survival.String())
			if err := os.WriteFile(filepath.Join(evidence, "pod-survival.txt"), []byte(survival.String()), 0o600); err != nil {
				return err
			}
			// What the new controllers did to the CRDs a GitOps controller
			// owns, then that controller's next reconcile.
			state, err := crdState()
			if err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(evidence, "crds-after-controller-start.txt"), []byte(state), 0o600); err != nil {
				return err
			}
			t.Logf("CRDs after the new controllers started:\n%s", state)
			if err := applyManifests(evidence, "manifests-reconcile"); err != nil {
				return err
			}
			if len(failures) != 0 {
				return fmt.Errorf("%d checks failed:\n%s", len(failures), strings.Join(failures, "\n"))
			}
			return nil
		}},
		// The supported skew: new control plane and Linux nodes, old Windows
		// kubelet and container runtime.
		{Name: "mixed-version-soak", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			if err := soak("mixed versions", 2, 2*time.Minute); err != nil {
				return err
			}
			soakStart = time.Now().UTC()
			time.Sleep(90 * time.Second)
			soakEnd = time.Now().UTC().Add(-5 * time.Second)
			report, err := u.report(evidence)
			if err != nil {
				return err
			}
			return quiet(report, soakStart, soakEnd)
		}},
		// The runtime rollout's steps, in its order: stage beside the serving
		// runtime, drain, stop kubelet, apply, start kubelet, verify, uncordon.
		{Name: "windows-containerd-upgrade", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			target := to["windowsContainerd"]
			name, err := u.ps(time.Minute, `[Environment]::MachineName.ToLowerInvariant()`)
			if err != nil {
				return err
			}
			name = strings.TrimSpace(name)
			nodeBefore, err := u.nodeObject(name)
			if err != nil {
				return err
			}
			if nodeBefore.Status.NodeInfo.OperatingSystem != "windows" || !strings.HasPrefix(nodeBefore.Status.NodeInfo.ContainerRuntimeVersion, "containerd://") {
				return fmt.Errorf("not a Windows node with an installed runtime: %+v", nodeBefore.Status.NodeInfo)
			}
			tx, err := transaction("to")
			if err != nil {
				return err
			}
			archive, err := download(target)
			if err != nil {
				return err
			}
			pid := `(Get-CimInstance Win32_Service -Filter "Name='containerd'").ProcessId`
			serving, err := u.ps(time.Minute, pid)
			if err != nil {
				return err
			}
			stage, err := tx.Stage(ctx, u.windows, archive, target.SHA256, target.Version)
			if err != nil {
				return err
			}
			if still, err := u.ps(time.Minute, pid); err != nil || strings.TrimSpace(still) != strings.TrimSpace(serving) || strings.TrimSpace(serving) == "0" {
				return fmt.Errorf("staging disturbed the serving runtime: %s -> %s (%v)", serving, still, err)
			}
			if _, err := u.kubectl(11*time.Minute, "--request-timeout=11m", "drain", name, "--ignore-daemonsets", "--timeout=10m"); err != nil {
				return fmt.Errorf("drain: %w", err)
			}
			abandon := func(cause error) error {
				_, startErr := u.ps(2*time.Minute, `Start-Service kubelet`)
				return errors.Join(fmt.Errorf("runtime upgrade failed; the node stays cordoned: %w", cause), startErr)
			}
			if _, err := u.ps(2*time.Minute, `Stop-Service kubelet; (Get-Service kubelet).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))`); err != nil {
				return abandon(err)
			}
			changed, err := tx.Apply(ctx, u.windows, target.SHA256, target.Version)
			if err != nil || !changed {
				return abandon(fmt.Errorf("apply changed=%v: %w", changed, err))
			}
			if _, err := u.ps(2*time.Minute, `Start-Service kubelet`); err != nil {
				return err
			}
			if err := u.until(5*time.Minute, func() error {
				node, err := u.nodeObject(name)
				if err != nil {
					return err
				}
				if node.UID != nodeBefore.UID || node.Status.NodeInfo.ContainerRuntimeVersion != "containerd://"+target.Version || !nodeReady(node) {
					return fmt.Errorf("node uid=%s runtime=%s ready=%v", node.UID, node.Status.NodeInfo.ContainerRuntimeVersion, nodeReady(node))
				}
				return nil
			}); err != nil {
				return abandon(err)
			}
			if !nodeBefore.Spec.Unschedulable {
				if _, err := u.kubectl(time.Minute, "uncordon", name); err != nil {
					return err
				}
			}
			service, err := u.ps(time.Minute, `(Get-CimInstance Win32_Service -Filter "Name='containerd'").PathName`)
			if err != nil || !strings.Contains(service, stage) {
				return fmt.Errorf("runtime service does not run from %s: %s (%v)", stage, service, err)
			}
			// A second apply of the same release must change nothing.
			if _, err := u.ps(2*time.Minute, `Stop-Service kubelet; (Get-Service kubelet).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))`); err != nil {
				return err
			}
			again, applyErr := tx.Apply(ctx, u.windows, target.SHA256, target.Version)
			if _, err := u.ps(2*time.Minute, `Start-Service kubelet`); err != nil {
				return err
			}
			if applyErr != nil || again {
				return fmt.Errorf("repeated apply changed=%v: %v", again, applyErr)
			}
			return waitWorkloads(15 * time.Minute)
		}},
		{Name: "windows-kubelet-upgrade", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			node, err := kubelet("to", to)
			if err != nil {
				return err
			}
			out, err := node.Upgrade(ctx, u.windows)
			_ = os.WriteFile(filepath.Join(evidence, "prepare-node.log"), []byte(out), 0o600)
			if err != nil {
				return err
			}
			return u.nodesReady(10*time.Minute, to["kubernetes"].Version, to["windowsKubelet"].Version)
		}},
		{Name: "windows-verify", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			node, err := u.nodeObject("windows")
			if err != nil {
				return err
			}
			info := node.Status.NodeInfo
			if info.KubeletVersion != "v"+to["windowsKubelet"].Version || info.ContainerRuntimeVersion != "containerd://"+to["windowsContainerd"].Version || node.Spec.Unschedulable {
				return fmt.Errorf("windows node: kubelet=%s runtime=%s unschedulable=%v", info.KubeletVersion, info.ContainerRuntimeVersion, node.Spec.Unschedulable)
			}
			hash, err := u.ps(time.Minute, `(Get-FileHash C:\k\kubelet.exe -Algorithm SHA256).Hash.ToLowerInvariant()`)
			if err != nil || strings.TrimSpace(hash) != to["windowsKubelet"].SHA256 {
				return fmt.Errorf("kubelet.exe is %s, pinned %s (%v)", strings.TrimSpace(hash), to["windowsKubelet"].SHA256, err)
			}
			if err := systemReady(10 * time.Minute); err != nil {
				return err
			}
			if err := waitWorkloads(15 * time.Minute); err != nil {
				return err
			}
			after, err := u.identities()
			if err != nil {
				return err
			}
			if err := writeIdentities(filepath.Join(evidence, "pods-after-windows.txt"), after); err != nil {
				return err
			}
			return soak("upgraded", 2, time.Minute)
		}},
		// The rollback a Windows node has: the kubelet goes back and forward
		// by the same script; the runtime transaction refuses to go back.
		{Name: "windows-rollback-probe", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			back, err := kubelet("from", from)
			if err != nil {
				return err
			}
			if out, err := back.Upgrade(ctx, u.windows); err != nil {
				return fmt.Errorf("kubelet back to %s: %w: %s", back.Version, err, out)
			}
			if err := u.nodesReady(10*time.Minute, to["kubernetes"].Version, from["windowsKubelet"].Version); err != nil {
				return err
			}
			if err := u.health("Windows kubelet rolled back", true); err != nil {
				return err
			}
			tx, err := transaction("to")
			if err != nil {
				return err
			}
			old := from["windowsContainerd"]
			pid := `(Get-CimInstance Win32_Service -Filter "Name='containerd'").ProcessId`
			serving, err := u.ps(time.Minute, pid)
			if err != nil {
				return err
			}
			if _, err := u.ps(2*time.Minute, `Stop-Service kubelet; (Get-Service kubelet).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(60))`); err != nil {
				return err
			}
			_, downgrade := tx.Apply(ctx, u.windows, old.SHA256, old.Version)
			if _, err := u.ps(2*time.Minute, `Start-Service kubelet`); err != nil {
				return err
			}
			still, err := u.ps(time.Minute, pid)
			if err != nil {
				return err
			}
			verdict := fmt.Sprintf("runtime downgrade to %s: %v\nserving process before %s after %s\n", old.Version, downgrade, strings.TrimSpace(serving), strings.TrimSpace(still))
			t.Log(verdict)
			if err := os.WriteFile(filepath.Join(evidence, "runtime-downgrade.txt"), []byte(verdict), 0o600); err != nil {
				return err
			}
			if downgrade == nil || !strings.Contains(downgrade.Error(), "downgrade refused") || strings.TrimSpace(serving) != strings.TrimSpace(still) {
				return fmt.Errorf("the runtime transaction did not refuse the downgrade cleanly: %s", verdict)
			}
			forward, err := kubelet("to", to)
			if err != nil {
				return err
			}
			if out, err := forward.Upgrade(ctx, u.windows); err != nil {
				return fmt.Errorf("kubelet forward to %s: %w: %s", forward.Version, err, out)
			}
			if err := u.nodesReady(10*time.Minute, to["kubernetes"].Version, to["windowsKubelet"].Version); err != nil {
				return err
			}
			if err := waitWorkloads(10 * time.Minute); err != nil {
				return err
			}
			return u.health("Windows kubelet rolled forward", true)
		}},
		{Name: "post-upgrade-link-cut", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			if err := u.apply(networkProbeObjects(winImage)...); err != nil {
				return err
			}
			defer func() {
				_, _ = u.kubectl(2*time.Minute, "delete", "pod", "hc-linux", "hc-windows", "--wait=true", "--ignore-not-found")
			}()
			if err := u.until(8*time.Minute, func() error {
				_, err := u.kubectl(30*time.Second, "wait", "--for=condition=Ready", "pod/hc-linux", "pod/hc-windows", "--timeout=10s")
				return err
			}); err != nil {
				return err
			}
			get := func(kind, name, field string) string {
				out, _ := u.kubectl(time.Minute, "get", kind, name, "-o", "jsonpath={"+field+"}")
				return strings.TrimSpace(out)
			}
			winIP, winService := get("pod", "hc-windows", ".status.podIP"), get("service", "svc-hc-windows-v4", ".spec.clusterIP")
			linuxIP, linuxService := get("pod", "hc-linux", ".status.podIP"), get("service", "svc-hc-linux-v4", ".spec.clusterIP")
			cid := strings.TrimPrefix(get("pod", "hc-windows", ".status.containerStatuses[0].containerID"), "containerd://")
			if winIP == "" || linuxIP == "" || winService == "" || linuxService == "" || cid == "" {
				return fmt.Errorf("probe pods have no addresses")
			}
			// Through each node's local runtime, never through the path cut.
			curl := func(fromWindows bool, target string) (int32, string) {
				argv := []string{"k0s", "kubectl", "--request-timeout=15s", "exec", "hc-linux", "--", "curl", "--fail", "--silent", "--show-error", "--connect-timeout", "3", "--max-time", "5", "http://" + target + ":8080"}
				node := u.linux
				if fromWindows {
					node = u.windows
					argv = upgradePS(windowsCtr + fmt.Sprintf(`& $ctr -n k8s.io tasks exec --exec-id probe-%d %s curl.exe --fail --silent --show-error --connect-timeout 3 --max-time 5 http://%s:8080; exit $LASTEXITCODE`, time.Now().UnixNano(), cid, target))
				}
				execCtx, done := context.WithTimeout(ctx, 40*time.Second)
				defer done()
				r, err := c.RPC().Exec(execCtx, &labv1.ExecRequest{Node: node.Ref(), Argv: argv, TimeoutMillis: 30000})
				if err != nil {
					return -1, err.Error()
				}
				return r.ExitCode, strings.TrimSpace(string(r.Stdout))
			}
			expect := func(fromWindows bool, target, body string, outage bool) error {
				code, out := curl(fromWindows, target)
				t.Logf("link cut probe fromWindows=%v target=%s exit=%d body=%q", fromWindows, target, code, out)
				if outage && code != 7 && code != 28 {
					return fmt.Errorf("probe to %s was not a network failure: exit %d %s", target, code, out)
				}
				if !outage && (code != 0 || out != body) {
					return fmt.Errorf("probe to %s: exit %d %q", target, code, out)
				}
				return nil
			}
			if err := errors.Join(expect(true, linuxIP, "ok linux", false), expect(true, linuxService, "ok linux", false)); err != nil {
				return err
			}
			fault, err := lab.SetLink(ctx, "windows", "eth1", false)
			if err != nil {
				return err
			}
			cut := errors.Join(expect(false, linuxIP, "ok linux", false), expect(true, winIP, "ok windows", false),
				expect(false, winIP, "", true), expect(false, winService, "", true), expect(true, linuxIP, "", true), expect(true, linuxService, "", true))
			if err := fault.Revert(ctx); err != nil {
				return errors.Join(cut, err)
			}
			if cut != nil {
				return cut
			}
			return u.health("link recovery", true)
		}},
		{Name: "post-upgrade-wan-cut", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			uplink, err := lab.SetLink(ctx, "tor", u.wanPort, false)
			if err != nil {
				return err
			}
			time.Sleep(20 * time.Second)
			internal := u.health("WAN cut, internal positive controls", false)
			if err := uplink.Revert(ctx); err != nil {
				return errors.Join(internal, err)
			}
			if internal != nil {
				return internal
			}
			if err := u.until(3*time.Minute, func() error { return u.health("WAN recovery", true) }); err != nil {
				return err
			}
			// The loops measured the cut itself: every client lost the WAN
			// path and nothing else.
			report, err := u.report(evidence)
			if err != nil {
				return err
			}
			for _, p := range report.Paths {
				lost := false
				for _, o := range p.Outages {
					for _, name := range o.Phases {
						lost = lost || name == "post-upgrade-wan-cut"
					}
				}
				if (p.Path == "wan") != lost {
					return fmt.Errorf("%s -> %s: outage during the WAN cut = %v", p.Source, p.Path, lost)
				}
			}
			return nil
		}},
		{Name: "post-upgrade-consumer", Collect: u.collect, Run: func(_ context.Context, evidence string) error {
			if workload == nil {
				t.Log("no pinned consumer supplied; prefix rotation and crash readback not run")
				return nil
			}
			if err := u.put(u.linux, "/usr/local/bin/kubernetes-workload", 0o755, workload); err != nil {
				return err
			}
			directory := fmt.Sprintf("/var/tmp/kubernetes-consumer-%d", time.Now().UnixNano())
			out, err := u.try(u.linux, 38*time.Minute, workloadCommand(directory, "/usr/local/bin/kubernetes-workload", workloadArgs)...)
			_ = os.WriteFile(filepath.Join(evidence, "consumer.log"), []byte(out), 0o600)
			if err != nil {
				return err
			}
			marker, found := os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SUCCESS"), false
			for _, line := range strings.Split(out, "\n") {
				found = found || strings.TrimSpace(line) == marker
			}
			if !found {
				return fmt.Errorf("consumer did not print %s", marker)
			}
			if os.Getenv("LABCONTAINERS_KUBERNETES_CRASH_VERIFY") == "1" {
				plan, err := readConsumerCrashPlan(out)
				if err != nil {
					return err
				}
				runKubernetesCrashConsumer(t, ctx, c, lab.ID(), workload, plan.Args, plan.Success)
			}
			if err := u.nodesReady(10*time.Minute, to["kubernetes"].Version, to["windowsKubelet"].Version); err != nil {
				return err
			}
			if err := waitWorkloads(15 * time.Minute); err != nil {
				return err
			}
			return u.health("post-consumer convergence", true)
		}},
	}
	runner := phase.Runner{Evidence: in.Evidence, Restored: restored,
		OnStart: func(name string, at time.Time) {
			u.marks = append(u.marks, probe.Mark{Time: at, Phase: name})
			t.Logf("=== phase %s", name)
		},
		OnEnd: func(r phase.Record) { t.Logf("=== phase %s %s in %.0fs %s", r.Name, r.Status, r.Seconds, r.Error) },
	}
	finalReport := func() {
		u.marks = append(u.marks, probe.Mark{Time: time.Now().UTC(), Phase: "finished"})
		report, err := u.report(in.Evidence)
		if err != nil {
			t.Errorf("probe report: %v", err)
		}
		t.Logf("outage windows per path:\n%s", report.Text())
		for _, p := range report.Paths {
			for _, o := range p.Outages {
				if o.Open && !t.Failed() {
					t.Errorf("%s -> %s is still failing at the end of the run (since %s)", p.Source, p.Path, o.Start.Format(time.RFC3339))
				}
			}
		}
	}
	defer finalReport()
	if _, err := runner.Run(ctx, phases...); err != nil {
		t.Fatal(err)
	}
	if lease.Err() != nil {
		t.Errorf("lease renewal: %v", lease.Err())
	}
	t.Log("IN_PLACE_UPGRADE_COMPLETE")
}

// verifyUpgradeMedia checks the Windows-visible namespace of the media
// before any VM is allocated.
func verifyUpgradeMedia(path, digest string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	if len(digest) != 64 {
		return fmt.Errorf("media SHA-256 is required")
	}
	visible, err := mediaFiles(path)
	if err != nil {
		return err
	}
	for _, name := range []string{"nssm.exe", "windows-pause.tar", "windows-workload.tar", "linux-pause.tar", "linux-workload.tar",
		"from/linux-node.tar", "from/linux-cni.tar", "from/linux-controllers.tar", "from/linux-proxy.tar", "from/linux-dns.tar", "from/linux-envoy.tar", "from/windows-node.tar", "from/windows-cni.tar", "from/windows-proxy.tar",
		"to/linux-node.tar", "to/linux-cni.tar", "to/linux-controllers.tar", "to/linux-proxy.tar", "to/linux-dns.tar", "to/linux-envoy.tar", "to/windows-node.tar", "to/windows-cni.tar", "to/windows-proxy.tar"} {
		if !visible["/"+name] {
			return fmt.Errorf("Windows-visible offline input missing: %s", name)
		}
	}
	sum, err := fileSHA256(path)
	if err != nil {
		return err
	}
	if sum != digest {
		return fmt.Errorf("media checksum mismatch: %s", sum)
	}
	return nil
}

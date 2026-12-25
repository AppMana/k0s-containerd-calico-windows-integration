package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/client"
	clab "github.com/appmana/labcontainers/pkg/containerlab"
	matrix "github.com/appmana/labcontainers/pkg/kubernetes"
	k0s "github.com/appmana/labcontainers/pkg/kubernetes/k0s"
	"github.com/appmana/labcontainers/pkg/kubernetes/kube"
	"github.com/appmana/labcontainers/pkg/network"
	"github.com/appmana/labcontainers/pkg/network/vyos"
	winprovision "github.com/appmana/labcontainers/pkg/windows"
	native "github.com/k0sproject/k0s/pkg/apis/k0s/v1beta1"
	"github.com/srl-labs/containerlab/core"
	"github.com/srl-labs/containerlab/links"
	"github.com/srl-labs/containerlab/types"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// TestLiveK0sWindowsNetwork is a product qualification, not an SDK default.
// The caller supplies hash-verified offline media and both prepared VM images.
// Topology, cluster configuration, pods, and services are upstream Go objects.
func TestLiveK0sWindowsNetwork(t *testing.T) {
	qualifyK0sWindowsNetwork(t, false)
}

func TestLiveK0sWindowsWAN(t *testing.T) {
	qualifyK0sWindowsNetwork(t, true)
}

func TestLiveWindowsServiceEgress(t *testing.T) {
	if os.Getenv("LABCONTAINERS_WINDOWS_SERVICE_EGRESS") != "1" {
		t.Skip("set LABCONTAINERS_WINDOWS_SERVICE_EGRESS=1 with the mixed-OS qualification inputs")
	}
	qualifyK0sWindowsNetworkMode(t, true, false, "windows-service-egress.sh")
}

func TestLiveWindowsACLChurn(t *testing.T) {
	if os.Getenv("LABCONTAINERS_WINDOWS_ACL_CHURN") != "1" {
		t.Skip("set LABCONTAINERS_WINDOWS_ACL_CHURN=1 with the mixed-OS qualification inputs")
	}
	qualifyK0sWindowsNetworkMode(t, true, false, aclChurnGate)
}

// TestLiveWindowsHostEndpoint qualifies the Windows endpoint lifecycle apart
// from the ACL churn measurement: a recreated sandbox gets Felix's ACLs, a
// host endpoint replacement under running pods is refused and surfaced, and a
// reboot with pods leaves no endpoint on a vanished namespace.
func TestLiveWindowsHostEndpoint(t *testing.T) {
	if os.Getenv("LABCONTAINERS_WINDOWS_HOST_ENDPOINT") != "1" {
		t.Skip("set LABCONTAINERS_WINDOWS_HOST_ENDPOINT=1 with the mixed-OS qualification inputs and the candidate's dataplane lab binary")
	}
	qualifyK0sWindowsNetworkMode(t, true, false, hostEndpointGate)
}

func qualificationTopology(linux, windows *types.NodeDefinition, wanImage string) *core.Config {
	config := &core.Config{Topology: &types.Topology{
		Nodes: map[string]*types.NodeDefinition{"linux": linux, "windows": windows},
		Links: []*links.LinkDefinition{{Link: &links.LinkBriefRaw{Endpoints: []string{"linux:eth1", "windows:eth1"}}}},
	}}
	if wanImage != "" {
		// Only the gateway has an external attachment. Containerlab calls its
		// runtime network "mgmt"; here it is exclusively the gateway's WAN.
		external := true
		config.Mgmt = &types.MgmtNet{Network: fmt.Sprintf("lc-wan-%d", time.Now().UnixNano()), IPv4Subnet: "172.31.254.0/24", ExternalAccess: &external}
		if subnet := os.Getenv("LABCONTAINERS_WAN_SUBNET"); subnet != "" {
			// An explicit per-run WAN avoids overlap with retained labs. Native
			// Containerlab validates the subnet; never discover or reuse a host network.
			config.Mgmt.IPv4Subnet = subnet
		}
		config.Topology.Nodes["gateway"] = &types.NodeDefinition{Kind: "linux", Image: wanImage, NetworkMode: "bridge", ImagePullPolicy: "Never", Entrypoint: "/bin/sleep", Cmd: "infinity", Sysctls: map[string]string{"net.ipv4.ip_forward": "1"}}
		config.Topology.Links = []*links.LinkDefinition{
			{Link: &links.LinkBriefRaw{Endpoints: []string{"linux:eth1", "gateway:eth1"}}},
			{Link: &links.LinkBriefRaw{Endpoints: []string{"windows:eth1", "gateway:eth2"}}},
		}
	}
	return config
}

func TestQualificationWANIsExplicit(t *testing.T) {
	for _, wanImage := range []string{"", "router:test"} {
		config := qualificationTopology(&types.NodeDefinition{NetworkMode: "none"}, &types.NodeDefinition{NetworkMode: "none"}, wanImage)
		for _, name := range []string{"linux", "windows"} {
			if config.Topology.Nodes[name].NetworkMode != "none" {
				t.Fatalf("%s has an implicit network", name)
			}
			count := 0
			for _, link := range config.Topology.Links {
				for _, endpoint := range link.Link.(*links.LinkBriefRaw).Endpoints {
					if endpoint == name+":eth1" {
						count++
					}
				}
			}
			if count != 1 {
				t.Fatalf("%s must have exactly one dataplane NIC", name)
			}
		}
		if (config.Mgmt != nil) != (wanImage != "") {
			t.Fatal("WAN must be explicit")
		}
	}
}

func qualifyK0sWindowsNetwork(t *testing.T, wan bool) {
	qualifyK0sWindowsNetworkMode(t, wan, false, "")
}

func TestLiveK0sWindowsRuntimeUpgradeBaseline(t *testing.T) {
	if os.Getenv("LABCONTAINERS_RUNTIME_UPGRADE_BASELINE") != "1" {
		t.Skip("explicit old-runtime workload baseline required")
	}
	if os.Getenv("LABCONTAINERS_KUBERNETES_IPV6") != "1" || os.Getenv("LABCONTAINERS_VYOS_IMAGE") == "" {
		t.Fatal("upgrade baseline requires real VyOS and dual-stack")
	}
	if os.Getenv("LABCONTAINERS_KUBERNETES_CRASH_VERIFY") != "" {
		t.Fatal("baseline preparation is not crash verification")
	}
	qualifyK0sWindowsNetworkMode(t, true, true, "")
}

func validateIPv6Consumer(workload []byte, marker string, upgradeBaseline bool) error {
	want := "PREFIX_ROTATION_COMPLETE"
	if upgradeBaseline {
		want = "RUNTIME_WORKLOAD_BASELINE_COMPLETE"
	}
	if len(workload) == 0 || marker != want {
		return fmt.Errorf("IPv6 qualification requires its pinned %s consumer; smoke checks alone are not a pass", want)
	}
	return nil
}

// gate names a script in this directory that runs on the Linux controller
// after the baseline health matrix and decides the test; empty runs the
// link-outage qualification.
func qualifyK0sWindowsNetworkMode(t *testing.T, wan, upgradeBaseline bool, gate string) {
	qualifyK0sWindowsNetworkModeWith(t, wan, upgradeBaseline, gate, false)
}

func qualifyK0sWindowsNetworkModeWith(t *testing.T, wan, upgradeBaseline bool, gate string, imageVolumes bool) {
	vyosImage := ""
	if wan {
		vyosImage = os.Getenv("LABCONTAINERS_VYOS_IMAGE")
	}
	if vyosImage != "" && os.Getenv("LABCONTAINERS_KUBERNETES_CNI") != "calico-bgp" {
		t.Fatal("VyOS ToR qualification requires explicit calico-bgp")
	}
	ipv6 := os.Getenv("LABCONTAINERS_KUBERNETES_IPV6")
	if ipv6 != "" && ipv6 != "1" {
		t.Fatal("LABCONTAINERS_KUBERNETES_IPV6 must be empty or 1")
	}
	if ipv6 == "1" && (os.Getenv("LABCONTAINERS_KUBERNETES_CNI") != "calico-bgp" || os.Getenv("LABCONTAINERS_K0S_DEPLOYMENT") != "stock-declarative") {
		t.Fatal("IPv6 qualification requires explicit stock-declarative calico-bgp")
	}
	tuple, err := readQualificationTuple(os.Getenv)
	if err != nil {
		t.Fatalf("qualification matrix: %v", err)
	}
	backend, err := readLinuxStateBackend(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	windowsSnap, err := readWindowsSnapshotter(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	externalRuntime, err := readWindowsRuntime(context.Background(), os.Getenv)
	if err != nil {
		t.Fatalf("Windows runtime inputs: %v", err)
	}
	if windowsSnap != "windows" && externalRuntime == nil {
		t.Fatal("a Windows snapshotter other than windows needs the external runtime inputs")
	}
	if imageVolumes && externalRuntime == nil {
		t.Fatal("image volume qualification requires the explicit Windows runtime under test")
	}
	if ipv6 == "1" && externalRuntime == nil {
		t.Fatal("prefix qualification requires the explicit runtime under test, not bundled stock containerd")
	}
	retainFor, err := qualificationRetention(os.Getenv("LABCONTAINERS_RETAIN_TTL"))
	if err != nil {
		t.Fatal(err)
	}
	var adapterBinary []byte
	if tuple.Linux.WindowsBGP != nil && tuple.Linux.WindowsBGP.DeclarativeManifests != nil {
		adapterBinary, err = stockBGPAdapterBinary(os.Getenv)
		if err != nil {
			t.Fatal(err)
		}
	}
	failureRetainFor, err := qualificationRetention(os.Getenv("LABCONTAINERS_RETAIN_ON_FAILURE_TTL"))
	if err != nil {
		t.Fatalf("failure retention: %v", err)
	}
	workload, workloadArgs, err := readKubernetesWorkload(os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD"), os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SHA256"), os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_ARGS"), os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SUCCESS"))
	if err != nil {
		t.Fatal(err)
	}
	if ipv6 == "1" {
		if err := validateIPv6Consumer(workload, os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SUCCESS"), upgradeBaseline); err != nil {
			t.Fatal(err)
		}
	}
	media := os.Getenv("LABCONTAINERS_CALICO_MEDIA")
	crashVerify := os.Getenv("LABCONTAINERS_KUBERNETES_CRASH_VERIFY")
	if crashVerify != "" && (crashVerify != "1" || workload == nil) {
		t.Fatal("crash verification requires explicit 1 and a pinned workload")
	}
	if media == "" {
		t.Skip("set LABCONTAINERS_CALICO_MEDIA, its _SHA256, and both VM image inputs")
	}
	f, err := os.Open(media)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != os.Getenv("LABCONTAINERS_CALICO_MEDIA_SHA256") {
		t.Fatalf("media checksum mismatch: %s", got)
	}
	if err := verifyWindowsMedia(media); err != nil {
		t.Fatal(err)
	}
	linuxImage, windowsImage := os.Getenv("LABCONTAINERS_VM_IMAGE"), os.Getenv("LABCONTAINERS_WINDOWS_IMAGE")
	if linuxImage == "" || windowsImage == "" {
		t.Fatal("both VM images must be explicit")
	}
	budget := 40 * time.Minute
	if workload != nil {
		budget += 40 * time.Minute
	}
	if crashVerify == "1" {
		budget += 40 * time.Minute
	}
	if imageVolumes {
		budget += 90 * time.Minute
	}
	if gate == aclRewriteGate {
		budget += aclRewriteBudget
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	stateDir, err := qualificationStateDir(os.Getenv("LABCONTAINERS_STATE_DIR"))
	if err != nil {
		t.Fatal(err)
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
	vm := func(image string) *types.NodeDefinition {
		return &types.NodeDefinition{
			Kind: "generic_vm", Image: image, NetworkMode: "none", ImagePullPolicy: "Never",
			Binds: []string{media + ":/qualification.iso:ro"}, Env: map[string]string{
				"QEMU_MEMORY": "8192", "QEMU_SMP": "4",
				"QEMU_ADDITIONAL_ARGS": "-drive file=/qualification.iso,format=raw,media=cdrom,readonly=on",
			},
		}
	}
	wanImage := ""
	if wan {
		wanImage = os.Getenv("LABCONTAINERS_WAN_IMAGE")
		if wanImage == "" {
			t.Fatal("WAN qualification requires explicit LABCONTAINERS_WAN_IMAGE with ip and iptables")
		}
	}
	topology := qualificationTopology(vm(linuxImage), vm(windowsImage), wanImage)
	if vyosImage != "" {
		topology = qualificationVyOSTopology(vm(linuxImage), vm(windowsImage), wanImage, vyosImage)
	}
	source, err := clab.Source(topology)
	if err != nil {
		t.Fatal(err)
	}
	lab, err := c.Start(ctx, &labv1.LabSpec{Topology: source, AllowExternalAccess: wan, Nodes: freshQualificationNodes(vyosImage != "")}, budget+5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("evidence: %s", lab.Artifacts())
	if retainFor > 0 {
		if err := lab.Keep(ctx, retainFor); err != nil {
			t.Fatal(err)
		}
		t.Logf("retained session=%s socket=%s state=%s ttl=%s", lab.ID(), c.Socket(), c.StateDirectory(), retainFor)
	}
	linux, windows := lab.Node("linux"), lab.Node("windows")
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
	psArgs := func(script string) []string {
		return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + script}
	}
	// Transport failure is never evidence of a successful network outage.
	exec := func(node *client.Node, timeout time.Duration, args ...string) *labv1.ExecResponse {
		t.Helper()
		ectx, done := context.WithTimeout(ctx, timeout+5*time.Second)
		defer done()
		r, err := c.RPC().Exec(ectx, &labv1.ExecRequest{Node: node.Ref(), Argv: args, TimeoutMillis: timeout.Milliseconds()})
		if err != nil {
			t.Fatalf("serial exec transport: %v", err)
		}
		return r
	}
	run := func(node *client.Node, args ...string) []byte {
		t.Helper()
		// The suite lifetime is not an individual command's budget. Long
		// imports/provisioning use their explicit deadlines at the call site.
		commandCtx, done := context.WithTimeout(ctx, 2*time.Minute)
		defer done()
		out, err := node.Commands().Exec(commandCtx, args...)
		if err != nil {
			t.Fatalf("%v: %s: %v", args, out, err)
		}
		return out
	}
	wait := func(node *client.Node, duration time.Duration, args ...string) []byte {
		t.Helper()
		wctx, done := context.WithTimeout(ctx, duration)
		defer done()
		for {
			attemptCtx, attemptDone := context.WithTimeout(wctx, 30*time.Second)
			out, err := node.Commands().Exec(attemptCtx, args...)
			attemptDone()
			if err == nil {
				return out
			}
			if wctx.Err() != nil {
				t.Fatalf("waiting for %v: %s: %v", args, out, err)
			}
			time.Sleep(2 * time.Second)
		}
	}
	defer func() {
		if t.Failed() {
			dctx, done := context.WithTimeout(context.Background(), 30*time.Second)
			out, err := linux.Commands().Exec(dctx, "sh", "-c", "k0s kubectl get nodes,pods -A -o wide; k0s kubectl get events -A --sort-by=.lastTimestamp | tail -60; k0s kubectl logs -n kube-system daemonset/kube-proxy-windows --tail=150; k0s kubectl logs -n kube-system daemonset/kube-proxy-windows --previous --tail=150; journalctl -u k0scontroller -n 50 --no-pager")
			done()
			t.Logf("Linux diagnostics: %s (%v)", out, err)
			calicoCtx, calicoDone := context.WithTimeout(context.Background(), 20*time.Second)
			calicoOut, calicoErr := linux.Commands().Exec(calicoCtx, "k0s", "kubectl", "logs", "-n", "kube-system", "daemonset/calico-node-windows", "-c", "node", "--tail=150")
			calicoDone()
			t.Logf("Calico Windows node diagnostics: %s (%v)", calicoOut, calicoErr)
			birdCtx, birdDone := context.WithTimeout(context.Background(), 20*time.Second)
			birdOut, birdErr := linux.Commands().Exec(birdCtx, "sh", "-c", "ls -l /var/run/calico/ /var/lib/calico/; k0s kubectl exec -n kube-system daemonset/calico-node -c calico-node -- birdcl -s /var/run/calico/bird.ctl show protocols all")
			birdDone()
			t.Logf("Linux BIRD protocols: %s (%v)", birdOut, birdErr)
			bgpCtx, bgpDone := context.WithTimeout(context.Background(), 30*time.Second)
			bgpOut, bgpErr := windows.Commands().Exec(bgpCtx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
				`Get-Service RemoteAccess | Format-List *; try { Get-BgpPeer | Format-List * } catch { "Get-BgpPeer: $_" }; Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Service Control Manager'} -ErrorAction SilentlyContinue | Where-Object { $_.Message -match 'RemoteAccess|Routing and Remote Access' } | Format-List TimeCreated, Id, LevelDisplayName, Message`)
			bgpDone()
			t.Logf("Windows RRAS and BGP: %s (%v)", bgpOut, bgpErr)
			// Use serial control: diagnostics must remain available when the
			// dataplane or Windows kubelet connectivity is broken.
			dctx, done = context.WithTimeout(context.Background(), 30*time.Second)
			defer done()
			out, err = windows.Commands().Exec(dctx, psArgs(`Get-Date -Format o; Get-Service k0sworker -ErrorAction SilentlyContinue; Get-ChildItem C:\var\lib\k0s -Filter 'k0s_*.log' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | ForEach-Object {Get-Content $_.FullName -Tail 60}; Get-NetAdapter | Format-Table -AutoSize; Get-NetRoute | Format-Table -AutoSize; if(Get-Command Get-HnsNetwork -ErrorAction SilentlyContinue){Get-HnsNetwork | ConvertTo-Json -Depth 12; Get-HnsEndpoint | ConvertTo-Json -Depth 12}; if(Test-Path C:\var\log\calico\cni\cni.log){Get-Content C:\var\log\calico\cni\cni.log -Tail 60}`)...)
			t.Logf("Windows diagnostics: %s (%v)", out, err)
		}
	}()
	wait(linux, 3*time.Minute, "test", "-b", "/dev/disk/by-label/LCQUAL")
	wait(linux, time.Minute, "test", "-b", "/dev/disk/by-id/virtio-lc-k0s-state")
	t.Log(string(run(linux, "sh", "-ec", controllerDiskScript, "controller-disk", "/var/lib/k0s", "/etc/fstab", backend.FS)))
	if err := persistControllerNetwork(ctx, c, lab.ID(), wan); err != nil {
		t.Fatal(err)
	}
	wait(windows, 5*time.Minute, psArgs(`if (!(Get-Volume -FileSystemLabel LCQUAL -ErrorAction SilentlyContinue)) { throw 'media unavailable' }`)...)
	// QEMU supplies a UTC RTC. A Windows image using Pacific local hardware
	// time otherwise starts seven hours ahead and corrupts token/cache timing.
	run(windows, psArgs(fmt.Sprintf(`Set-TimeZone -Id UTC; Set-Date -Date ([DateTime]::Parse('%s').ToLocalTime()) | Out-Null; $v=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; if($v.CurrentBuild -ne '20348' -or $v.UBR -lt 5622){throw 'unexpected Windows kernel'}; New-NetFirewallRule -Name LabQualificationKubelet -DisplayName LabQualificationKubelet -Direction Inbound -Action Allow -Protocol TCP -LocalPort 10250 -RemoteAddress 192.0.2.10 | Out-Null`, time.Now().UTC().Format(time.RFC3339)))...)
	run(linux, "sh", "-ec", controllerDiskMounted(backend.FS)+`
iface=$(ls /sys/class/net | grep -v '^lo$')
test "$(printf '%s\n' "$iface" | wc -l)" = 1
ip link set "$iface" up
ip addr add 192.0.2.10/24 dev "$iface"
ip route add 10.96.0.0/12 dev "$iface"
# Calico's proxy-ARP gateway needs a unicast route even without a default.
ip route add 169.254.1.1/32 dev "$iface"
test -z "$(ip -4 route show default)"
test -z "$(ip -6 route show default)"
mkdir -p /mnt/qualification /var/lib/k0s/images
mount -o ro /dev/disk/by-label/LCQUAL /mnt/qualification
`)
	if err := verifyQualificationDigest(tuple.Linux.DistributionBinary, string(run(linux, "sha256sum", "/mnt/qualification/k0s"))); err != nil {
		t.Fatal(err)
	}
	run(linux, "sh", "-ec", controllerDiskMounted(backend.FS)+`
install -m 0755 /mnt/qualification/k0s /usr/local/bin/k0s
cp /mnt/qualification/linux-*.tar /var/lib/k0s/images/
`)
	if version := strings.TrimSpace(string(run(linux, "k0s", "version"))); version != tuple.Linux.DistributionBinary.Version {
		t.Fatalf("Linux distribution version %q does not match pinned %q", version, tuple.Linux.DistributionBinary.Version)
	}
	t.Log("preparing Windows Containers feature (separate provisioning deadline)")
	if err := winprovision.ConfigureUnattendedRecovery(ctx, windows); err != nil {
		t.Fatalf("unattended lab recovery policy: %v", err)
	}
	if err := winprovision.EnsureFeatures(ctx, windows, winprovision.FeatureOptions{Names: []string{"Containers"}, AllowReboot: true}); err != nil {
		t.Fatalf("Windows feature preparation: %v", err)
	}
	rebootWindows := func() error {
		boot := strings.TrimSpace(string(run(windows, psArgs(`(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks`)...)))
		if _, err := strconv.ParseInt(boot, 10, 64); err != nil {
			return fmt.Errorf("invalid boot identity %q", boot)
		}
		run(windows, psArgs(`shutdown.exe /r /t 2; if($LASTEXITCODE -ne 0){throw 'guest reboot request failed'}`)...)
		wait(windows, 5*time.Minute, psArgs(fmt.Sprintf(`$boot=(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks; if($boot -eq %s){throw 'waiting for new guest boot'}; $boot`, boot))...)
		return nil
	}
	if err := prepareRefsBootStart(func(script string) (string, error) {
		result := exec(windows, 2*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
		if result.ExitCode != 0 {
			return "", fmt.Errorf("ReFS boot start: %s %s", result.Stdout, result.Stderr)
		}
		return string(result.Stdout), nil
	}, rebootWindows); err != nil {
		t.Fatal(err)
	}
	if tuple.Linux.CNI == matrix.CNICalicoBGP {
		const scriptPath = `C:\rras-prerequisites.ps1`
		if err := windows.Put(ctx, scriptPath, 0600, rrasPrerequisites); err != nil {
			t.Fatal(err)
		}
		digest := run(windows, psArgs(`$hash=Get-FileHash -Algorithm SHA256 -LiteralPath C:\rras-prerequisites.ps1; '{0} rras.ps1' -f $hash.Hash`)...)
		if err := verifyQualificationDigest(tuple.Linux.WindowsBGP.RRASTooling, string(digest)); err != nil {
			t.Fatal(err)
		}
		err := prepareRRAS(func(mode string) (string, error) {
			result := exec(windows, 8*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-File", scriptPath, "-Mode", mode)
			if result.ExitCode != 0 {
				return "", fmt.Errorf("RRAS %s failed: %s %s", mode, result.Stdout, result.Stderr)
			}
			return string(result.Stdout), nil
		}, rebootWindows)
		if err != nil {
			t.Fatal(err)
		}
	}
	aksSKU, err := aksRegistryToggle()
	if err != nil {
		t.Fatal(err)
	}
	if aksSKU != "" {
		if err := applyAKSRegistry(aksSKU, func(script string) (string, error) {
			result := exec(windows, 5*time.Minute, psArgs(script)...)
			if result.ExitCode != 0 {
				return "", fmt.Errorf("%s %s", result.Stdout, result.Stderr)
			}
			return string(result.Stdout), nil
		}, rebootWindows, t.Logf); err != nil {
			t.Fatal(err)
		}
	}
	windowsDigest := run(windows, psArgs(`$v=@(Get-Volume -FileSystemLabel LCQUAL); if($v.Count -ne 1){throw 'expected one media volume'}; $hash=Get-FileHash -Algorithm SHA256 -LiteralPath ($v[0].DriveLetter+':\k0s.exe'); '{0} k0s.exe' -f $hash.Hash`)...)
	if err := verifyQualificationDigest(tuple.WindowsBinary, string(windowsDigest)); err != nil {
		t.Fatal(err)
	}
	run(windows, psArgs(`$n=@(Get-NetAdapter -Physical); if($n.Count -ne 1){throw 'expected one NIC'}; Set-NetIPInterface -InterfaceIndex $n[0].ifIndex -AddressFamily IPv4 -Dhcp Disabled; New-NetIPAddress -InterfaceIndex $n[0].ifIndex -IPAddress 192.0.2.20 -PrefixLength 24 | Out-Null; if(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue){throw 'unexpected default route'}; $v=Get-Volume -FileSystemLabel LCQUAL; $media="$($v.DriveLetter):\"; if(Test-Path C:\var\lib\k0s){throw 'unexpected prior k0s state'}; New-Item -ItemType Directory -Force C:\LabQualification,C:\var\lib\k0s\images | Out-Null; Copy-Item ($media+'k0s.exe') C:\LabQualification\k0s.exe; Copy-Item ($media+'windows-*.tar') C:\var\lib\k0s\images\; & C:\LabQualification\k0s.exe version; if($LASTEXITCODE -ne 0){throw 'k0s version failed'}`)...)
	if version := strings.TrimSpace(string(run(windows, psArgs(`& C:\LabQualification\k0s.exe version; if($LASTEXITCODE -ne 0){throw 'k0s version failed'}`)...))); version != tuple.WindowsBinary.Version {
		t.Fatalf("Windows distribution version %q does not match pinned %q", version, tuple.WindowsBinary.Version)
	}
	if wan {
		if vyosImage != "" {
			tor := lab.Node("tor")
			wait(tor, 5*time.Minute, "sh", "-ec", fmt.Sprintf(`test "$(. /etc/os-release; echo "$ID")" = vyos && printf '%%s  /usr/share/vyos/templates/load-balancing/nftables-wlb.j2\n' %s | sha256sum -c -`, qualificationVyOSWLBTemplateSHA256))
			ports, err := network.InterfaceNames(ctx, tor.Commands(), vyosPortMACs...)
			if err != nil {
				t.Fatal(err)
			}
			if err := vyos.Apply(ctx, tor.Commands(), vyosToRConfiguration(ports, ipv6 == "1")); err != nil {
				t.Fatal(err)
			}
			// The upstream fixture has no cluster-facing bridge. All LAN/WAN
			// routing and cluster-prefix learning must happen in the real VyOS VM.
			// Observe startup only. Never repair WAN state from the test.
			wait(lab.Node("gateway"), 90*time.Second, "sh", "-ec", `
ip -4 addr show dev eth1 | grep -q '198.18.0.1/30'
ip -6 addr show dev eth1 | grep -q '2001:db8:ffff::1/64'
ip -4 route show 10.244.0.0/16 | grep -q 'via 198.18.0.2'
ip -6 route show 2001:db8:100::/56 | grep -q 'via 2001:db8:ffff::2'
`)
		} else {
			// NAT only node-source traffic: an unmasqueraded pod must not pass.
			// Keep forwarding rules inside the gateway namespace, not on the host.
			run(lab.Node("gateway"), "sh", "-ec", `
ip link add lan type bridge
ip link set eth1 master lan
ip link set eth2 master lan
ip link set eth1 up
ip link set eth2 up
ip link set lan up
ip addr add 192.0.2.1/24 dev lan
iptables -P FORWARD DROP
iptables -A FORWARD -i lan -o lan -j ACCEPT
iptables -A FORWARD -i eth0 -o lan -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i lan -o eth0 -s 192.0.2.0/24 -d 1.1.1.1/32 -p tcp --dport 443 -j ACCEPT
iptables -t nat -A POSTROUTING -s 192.0.2.0/24 -o eth0 -j MASQUERADE
`)
		}
		run(linux, "sh", "-ec", `ip route add default via 192.0.2.1; ip route get 1.1.1.1`)
		run(windows, psArgs(`$n=@(Get-NetAdapter -Physical); New-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $n[0].ifIndex -NextHop 192.0.2.1 | Out-Null`)...)
	}
	image := func(repo, digest string) *native.ImageSpec {
		return &native.ImageSpec{Image: repo, Version: "pinned@sha256:" + digest}
	}
	images := &native.ClusterImages{DefaultPullPolicy: "Never",
		// k0s v1.37.4+k0s.0 defaults for pause and CoreDNS, as their
		// linux/amd64 and Windows Server 2022 members. The Calico and
		// kube-proxy images come from the release lock.
		Pause:   image("quay.io/k0sproject/pause", "3fd84d58de3c3c61df545c1597fb76427a014a60778538225776e619214e8e90"),
		CoreDNS: image("quay.io/k0sproject/coredns", "dea9a8742b34c8ef2e06347175f5dc14596b714a85e9d4d44131197667e6f2b4"),
		Windows: &native.WindowsImageSpec{Pause: image("registry.k8s.io/pause", "fdc4b10480e0e8e97829b075ff7649b4ffadae1c97d35e608212dc526b82d4d0")},
	}
	if err := applyQualificationImages(images); err != nil {
		t.Fatal(err)
	}
	// CoreDNS's own configuration language is passed through in its native
	// Kubernetes ConfigMap. No upstream DNS exists in this isolated topology.
	dnsPatch, err := json.Marshal(&v1.ConfigMap{Data: map[string]string{"Corefile": `.:53 {
    errors
    health
    ready
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
        ttl 30
    }
    prometheus :9153
    cache 30
    reload
    loadbalance
}
`}})
	if err != nil {
		t.Fatal(err)
	}
	config := &native.ClusterConfig{TypeMeta: metav1.TypeMeta{APIVersion: native.ClusterConfigAPIVersion, Kind: native.ClusterConfigKind}, Spec: &native.ClusterSpec{
		API: &native.APISpec{Address: "192.0.2.10", SANs: []string{"192.0.2.10"}}, Images: images,
		Network: &native.Network{PodCIDR: "10.244.0.0/16", ServiceCIDR: "10.96.0.0/12", Calico: &native.Calico{MTU: 1450, VxlanVNI: 4096, VxlanPort: 4789, IPAutodetectionMethod: "can-reach=192.0.2.20"}, CoreDNS: &native.CoreDNS{Patches: native.Patches{{Target: native.PatchTarget{Kind: "ConfigMap", Name: "coredns", Namespace: "kube-system"}, Patch: native.PatchSpec{Type: native.MergePatchType, Content: string(dnsPatch)}}}}},
	}}
	if err := k0s.ConfigureNetwork(config, tuple.Linux); err != nil {
		t.Fatal(err)
	}
	configureQualificationIPv6(config)
	if imageVolumes {
		enableImageVolumeWritable(config)
	}
	if ipv6 == "1" {
		// Declare host addressing before Calico observes or bridges either NIC.
		// Never restore addresses or routes in response to a failed assertion.
		run(linux, "sh", "-ec", `iface=$(for p in /sys/class/net/*; do test ! -e "$p/device" || basename "$p"; done); test "$(printf '%s\n' "$iface" | wc -l)" = 1; sysctl -w net.ipv6.conf.all.forwarding=1; ip -6 addr add fd00:10::10/64 dev "$iface"`)
		run(windows, psArgs(`$n=@(Get-NetAdapter -Physical); if($n.Count -ne 1){throw 'expected one data NIC'}; New-NetIPAddress -InterfaceIndex $n[0].ifIndex -IPAddress fd00:10::20 -PrefixLength 64 -AddressFamily IPv6 | Out-Null; Set-NetIPInterface -InterfaceIndex $n[0].ifIndex -AddressFamily IPv6 -Forwarding Enabled`)...)
	}
	if err := k0s.WriteConfig(ctx, linux.Commands(), "/etc/k0s/k0s.yaml", config); err != nil {
		t.Fatal(err)
	}
	run(linux, "sh", "-ec", controllerDiskMounted(backend.FS))
	if dropIn := backend.containerdDropIn(); dropIn != nil {
		run(linux, "mkdir", "-p", "/etc/k0s/containerd.d")
		if err := linux.Put(ctx, "/etc/k0s/containerd.d/snapshotter.toml", 0644, dropIn); err != nil {
			t.Fatal(err)
		}
	}
	if err := k0s.Install(ctx, linux.Commands(), "controller", "--enable-worker", "--no-taints", "--config=/etc/k0s/k0s.yaml", "--disable-components=metrics-server,konnectivity-server,autopilot", "--kubelet-extra-args=--node-ip=192.0.2.10 --hostname-override=linux"); err != nil {
		t.Fatal(err)
	}
	run(linux, "k0s", "start")
	wait(linux, 5*time.Minute, "k0s", "kubectl", "get", "--raw", "/readyz")
	if tuple.Linux.WindowsBGP != nil && tuple.Linux.WindowsBGP.DeclarativeManifests != nil {
		// Stock k0s owns Linux Calico and its CRDs. The independently owned
		// Windows resources are installed before joining the Windows worker;
		// they are not late repairs to a failed networking test.
		data, err := stockBGPManifests()
		if err != nil {
			t.Fatal(err)
		}
		if err := tuple.Linux.WindowsBGP.VerifyDeclarativeManifests(data); err != nil {
			t.Fatal(err)
		}
		const adapterPath = "/usr/local/bin/calico-windows-adapter"
		if err := linux.Put(ctx, adapterPath, 0755, adapterBinary); err != nil {
			t.Fatal(err)
		}
		args := stockBGPAdapterArgs()
		rendered := run(linux, append([]string{adapterPath}, append(args, "--mode=render")...)...)
		if !bytes.Equal(bytes.TrimSpace(rendered), data) {
			t.Fatal("guest adapter output differs from reviewed native manifest")
		}
		args = append(args, "--mode=apply", "--kubeconfig=/var/lib/k0s/pki/admin.conf", "--timeout=3m", "--approve-sha256="+fmt.Sprintf("%x", sha256.Sum256(data)))
		run(linux, append([]string{adapterPath}, args...)...)
	}
	token := run(linux, "k0s", "token", "create", "--role=worker", "--expiry=1h")
	if err := windows.Put(ctx, `C:\LabQualification\token`, 0600, bytes.TrimSpace(token)); err != nil {
		t.Fatal(err)
	}
	// Establish administrator intent before Calico can snapshot or rebind the
	// adapter. Node Ready alone does not order this against HNS initialization.
	// This is the only route setup; every post-join check is observation-only.
	t.Log(string(run(windows, psArgs(windowsServiceRoute)...)))
	runtimeImages := qualificationRuntimeImages(windowsSnap)
	if externalRuntime != nil {
		// Invoke the reviewed deployment implementation, not an installer copied
		// into this test. Fresh installation and configuration are explicit.
		run(windows, psArgs(`if(Get-Service containerd -ErrorAction SilentlyContinue){throw 'unexpected existing external runtime'}`)...)
		if err := windows.Put(ctx, `C:\LabQualification\runtime-transaction.ps1`, 0600, externalRuntime.transaction); err != nil {
			t.Fatal(err)
		}
		if err := windows.Put(ctx, `C:\LabQualification\runtime.toml`, 0600, windowsSnap.runtimeConfig(externalRuntime.config)); err != nil {
			t.Fatal(err)
		}
		script := fmt.Sprintf(`$media=(Get-Volume -FileSystemLabel LCQUAL).DriveLetter+':\';
$stage=& C:\LabQualification\runtime-transaction.ps1 -Mode Stage -Version '%s' -ArchiveSHA256 '%s' -Archive ($media+'%s') | ConvertFrom-Json;
& C:\LabQualification\runtime-transaction.ps1 -Mode Apply -Version '%s' -ArchiveSHA256 '%s' -ConfigPath C:\LabQualification\runtime.toml -AllowFreshInstall | Out-Null;
$stage | ConvertTo-Json -Compress`, externalRuntime.Version, externalRuntime.ArchiveSHA256, externalRuntime.ArchiveName, externalRuntime.Version, externalRuntime.ArchiveSHA256)
		result := exec(windows, 8*time.Minute, psArgs(script)...)
		if result.ExitCode != 0 {
			t.Fatalf("external runtime preparation: %s %s", result.Stdout, result.Stderr)
		}
		var staged struct {
			Stage string `json:"stage"`
		}
		if err := json.Unmarshal(result.Stdout, &staged); err != nil || staged.Stage == "" {
			t.Fatalf("runtime transaction returned invalid stage: %s (%v)", result.Stdout, err)
		}
		runtimeImages.Command = []string{staged.Stage + `\bin\ctr.exe`, "--namespace", "k8s.io"}
		// Stock k0s skips bundle imports with external CRI. Shared SDK
		// provisioning imports the explicit offline set into that runtime.
		var archives []string
		for _, name := range []string{"cni", "node", "pause", "proxy", "workload"} {
			archives = append(archives, `C:\var\lib\k0s\images\windows-`+name+".tar")
		}
		importCtx, cancel := context.WithTimeout(ctx, 8*time.Minute)
		err := runtimeImages.Import(importCtx, windows.Commands(), archives, true)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	run(windows, windowsWorkerInstallArgs(externalRuntime != nil)...)
	run(windows, `C:\LabQualification\k0s.exe`, "start")
	wait(linux, 7*time.Minute, "k0s", "kubectl", "wait", "--for=condition=Ready", "node/linux", "node/windows", "--timeout=10s")
	if externalRuntime != nil {
		var observed v1.Node
		if err := json.Unmarshal(run(linux, "k0s", "kubectl", "get", "node", "windows", "-o", "json"), &observed); err != nil {
			t.Fatal(err)
		}
		if observed.Status.NodeInfo.ContainerRuntimeVersion != "containerd://"+externalRuntime.Version {
			t.Fatalf("Windows kubelet is not using the selected runtime: %s", observed.Status.NodeInfo.ContainerRuntimeVersion)
		}
	}
	wait(linux, 5*time.Minute, "k0s", "kubectl", "rollout", "status", "daemonset/calico-node-windows", "-n", "kube-system", "--timeout=10s")
	if vyosImage != "" {
		api := &kube.Client{Bastion: linux.Commands(), Kubectl: []string{"k0s", "kubectl"}, ControlPlanes: []string{"192.0.2.10"}}
		if err := api.ApplyObjects(ctx, vyosBGPPeers(ipv6 == "1")...); err != nil {
			t.Fatal(err)
		}
	}
	// Fail on route loss before spending minutes unpacking workload layers.
	t.Log(string(run(windows, psArgs(windowsServiceRouteAssert)...)))
	winImage := networkProbeWindowsImage
	t.Log("preparing Windows workload layers before kubelet CreateContainer")
	runtimeImages.LocalImport = true
	prepareCtx, cancelPrepare := context.WithTimeout(ctx, 12*time.Minute)
	err = runtimeImages.Import(prepareCtx, windows.Commands(), []string{`C:\var\lib\k0s\images\windows-workload.tar`}, false)
	if err == nil {
		err = runtimeImages.RequireReady(prepareCtx, windows.Commands(), []string{winImage})
	}
	cancelPrepare()
	if err != nil {
		t.Fatalf("Windows layer preparation: %v", err)
	}
	// Calico configuration/RBAC must come from the pinned installer or the
	// explicitly verified declarative deployment, never test-side repairs.
	objects := networkProbeObjects(winImage)
	list := &metav1.List{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "List"}}
	for _, object := range objects {
		list.Items = append(list.Items, runtime.RawExtension{Object: object})
	}
	body, err := json.Marshal(list)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := linux.Commands().Pipe(ctx, bytes.NewReader(body), "k0s", "kubectl", "apply", "-f", "-"); err != nil {
		t.Fatalf("apply: %s: %v", out, err)
	}
	wait(linux, 5*time.Minute, "k0s", "kubectl", "wait", "--for=condition=Ready", "pod/hc-linux", "pod/hc-windows", "--timeout=10s")
	healthScript, err := os.ReadFile("ipv6-health-check.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := linux.Put(ctx, "/usr/local/bin/calico-health-check", 0755, healthScript); err != nil {
		t.Fatal(err)
	}
	if err := linux.Put(ctx, "/usr/local/bin/kubectl", 0755, []byte("#!/bin/sh\nexec /usr/local/bin/k0s kubectl --request-timeout=15s \"$@\"\n")); err != nil {
		t.Fatal(err)
	}
	health := func(phase string, external bool) {
		t.Helper()
		t.Log(string(run(windows, psArgs(windowsServiceRouteAssert)...)))
		args := []string{"bash", "/usr/local/bin/calico-health-check", "--existing", "--namespace", "default", "--ipv4-only", "--skip-inbound"}
		count := 12
		if !external {
			args = append(args, "--skip-external")
			count = 10
		}
		args = append(args, "linux", "windows")
		r := exec(linux, 3*time.Minute, args...)
		t.Logf("%s health script: %s %s", phase, r.Stdout, r.Stderr)
		if r.ExitCode != 0 || !strings.Contains(string(r.Stdout), fmt.Sprintf("Total: %d  Pass: %d  Fail: 0", count, count)) {
			t.Fatalf("%s health matrix failed (exit %d)", phase, r.ExitCode)
		}
	}
	get := func(kind, name, field string) string {
		return strings.TrimSpace(string(run(linux, "k0s", "kubectl", "get", kind, name, "-o", "jsonpath={"+field+"}")))
	}
	winIP, serviceIP := get("pod", "hc-windows", ".status.podIP"), get("service", "svc-hc-windows-v4", ".spec.clusterIP")
	linuxIP, linuxServiceIP := get("pod", "hc-linux", ".status.podIP"), get("service", "svc-hc-linux-v4", ".spec.clusterIP")
	cid := strings.TrimPrefix(get("pod", "hc-windows", ".status.containerStatuses[0].containerID"), "containerd://")
	if cid == "" {
		t.Fatal("missing Windows container ID")
	}
	probe := func(node *client.Node, target string) *labv1.ExecResponse {
		if node == linux {
			return exec(node, 20*time.Second, "k0s", "kubectl", "--request-timeout=15s", "exec", "hc-linux", "--", "sh", "-c", `command -v curl >/dev/null || exit 90; curl --fail --silent --show-error --connect-timeout 3 --max-time 5 "$1"`, "probe", "http://"+target+":8080")
		}
		// Execute inside the ordinary container through serial -> local runtime,
		// never through the API server/kubelet path being deliberately severed.
		return exec(node, 20*time.Second, `C:\LabQualification\k0s.exe`, "ctr", "tasks", "exec", "--exec-id", fmt.Sprintf("probe-%d", time.Now().UnixNano()), cid, "curl.exe", "--fail", "--silent", "--show-error", "--connect-timeout", "3", "--max-time", "5", "http://"+target+":8080")
	}
	check := func(node *client.Node, target, body string, outage bool) {
		t.Helper()
		r := probe(node, target)
		t.Logf("probe %s target=%s exit=%d body=%q stderr=%q", node.Ref().GetNode(), target, r.ExitCode, r.Stdout, r.Stderr)
		if outage {
			// curl 7 = connection failed, 28 = request deadline. Other failures
			// (missing command, runtime failure, HTTP errors) are not outages.
			if r.ExitCode != 7 && r.ExitCode != 28 {
				t.Fatalf("not an expected network failure: %d", r.ExitCode)
			}
		} else if r.ExitCode != 0 || strings.TrimSpace(string(r.Stdout)) != body {
			t.Fatalf("unexpected reachability result: %+v", r)
		}
	}
	verifyToR := func() {
		t.Helper()
		if vyosImage != "" {
			verifyVyOSRoutes(t, ipv6 == "1", func(node string, args ...string) []byte {
				return run(lab.Node(node), args...)
			})
		}
	}
	health("baseline", wan)
	if imageVolumes {
		cases, err := readImageVolumeCases(os.Getenv, windowsSnap)
		if err != nil {
			t.Fatal(err)
		}
		try := func(node *client.Node, timeout time.Duration, args ...string) (*labv1.ExecResponse, error) {
			ectx, done := context.WithTimeout(ctx, timeout+5*time.Second)
			defer done()
			return c.RPC().Exec(ectx, &labv1.ExecRequest{Node: node.Ref(), Argv: args, TimeoutMillis: timeout.Milliseconds()})
		}
		(&imageVolumeLab{t: t, ctx: ctx, linux: linux, windows: windows, exec: exec, try: try, windowsCtr: runtimeImages.Command, windowsSnap: windowsSnap, backend: backend, cases: cases}).qualify()
		return
	}
	if gate == hostEndpointGate {
		recreateWindowsSandbox(t, windows, linux, exec, run, linuxIP, linuxServiceIP)
		verifyHostEndpointRefusal(t, ctx, windows, linux, exec, run, linuxIP)
		verifyRebootWithPodsLeavesNoStaleEndpoints(t, ctx, windows, linux, run)
		return
	}
	if gate == aclRewriteGate {
		gateCtx, gateDone := context.WithTimeout(ctx, aclRewriteBudget)
		defer gateDone()
		compareACLRewrites(t, gateCtx, windows, linux, run)
		return
	}
	if gate != "" {
		installServiceEgressCandidate(t, ctx, windows, linux)
		data, err := os.ReadFile(gate)
		if err != nil {
			t.Fatal(err)
		}
		if err := linux.Put(ctx, "/tmp/"+gate, 0755, data); err != nil {
			t.Fatal(err)
		}
		// A gate runs timed phases (the ACL churn gate holds probes for two
		// 180 s phases), so it gets its own deadline, not run's per-command one.
		gateCtx, gateDone := context.WithTimeout(ctx, 20*time.Minute)
		defer gateDone()
		if gate == aclChurnGate {
			setProductionIPCooldown(t, ctx, linux, run)
			enableWindowsFelixDebug(t, ctx, linux)
		}
		var stopFelix func() ([]byte, error)
		if gate == aclChurnGate {
			var ferr error
			if stopFelix, ferr = followWindowsFelix(gateCtx, linux); ferr != nil {
				t.Fatal(ferr)
			}
		}
		out, err := linux.Commands().Exec(gateCtx, "bash", "/tmp/"+gate)
		t.Log(string(out))
		if gate == aclChurnGate {
			logs, ferr := stopFelix()
			if ferr != nil {
				t.Errorf("felix log: %v", ferr)
			} else {
				reportFelixWrites(t, out, logs)
			}
			verifyChurnIPAMLeftovers(t, ctx, linux, run)
		}
		if err != nil {
			t.Fatalf("gate %s: %v", gate, err)
		}
		return
	}
	verifyToR()
	check(windows, linuxIP, "ok linux", false)
	check(windows, linuxServiceIP, "ok linux", false)
	fault, err := lab.SetLink(ctx, "windows", "eth1", false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		rctx, done := context.WithTimeout(context.Background(), 15*time.Second)
		defer done()
		if err := fault.Revert(rctx); err != nil {
			t.Errorf("restore link: %v", err)
		}
	}()
	check(linux, linuxIP, "ok linux", false)
	check(windows, winIP, "ok windows", false)
	for _, target := range []string{winIP, serviceIP} {
		check(linux, target, "", true)
	}
	for _, target := range []string{linuxIP, linuxServiceIP} {
		check(windows, target, "", true)
	}
	if err := fault.Revert(ctx); err != nil {
		t.Fatal(err)
	}
	health("recovery", wan)
	verifyToR()
	if wan {
		gateway := lab.Node("gateway")
		faultNode, faultPort := "gateway", "eth0"
		if vyosImage != "" {
			faultNode, faultPort = "tor", "eth3"
		} else {
			run(gateway, "sh", "-ec", "ip -4 route show default > /tmp/wan-default-route; test -s /tmp/wan-default-route")
		}
		uplink, err := lab.SetLink(ctx, faultNode, faultPort, false)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			rctx, done := context.WithTimeout(context.Background(), 15*time.Second)
			defer done()
			if err := uplink.Revert(rctx); err != nil {
				t.Errorf("restore WAN: %v", err)
			}
		}()
		for _, node := range []*client.Node{linux, windows} {
			args := []string{"curl.exe", "-fsSk", "--ssl-no-revoke", "--connect-timeout", "3", "--max-time", "5", "https://1.1.1.1/", "-o", "NUL"}
			if node == linux {
				args = []string{"k0s", "kubectl", "--request-timeout=15s", "exec", "hc-linux", "--", "curl", "-fsSk", "--connect-timeout", "3", "--max-time", "5", "https://1.1.1.1/", "-o", "/dev/null"}
			} else {
				args = append([]string{`C:\LabQualification\k0s.exe`, "ctr", "tasks", "exec", "--exec-id", fmt.Sprintf("wan-%d", time.Now().UnixNano()), cid}, args...)
			}
			r := exec(node, 20*time.Second, args...)
			t.Logf("WAN outage %s: exit=%d stderr=%s", node.Ref().GetNode(), r.ExitCode, r.Stderr)
			if r.ExitCode != 7 && r.ExitCode != 28 {
				t.Fatalf("WAN outage was not a network failure: %+v", r)
			}
		}
		health("WAN cut, internal positive controls", false)
		if err := uplink.Revert(ctx); err != nil {
			t.Fatal(err)
		}
		// Restore the exact route removed by lowering the uplink.
		if vyosImage == "" {
			run(gateway, "sh", "-ec", `ip route replace $(cat /tmp/wan-default-route)`)
		}
		health("WAN recovery", true)
		verifyToR()
	}
	t.Log("bidirectional ordinary pod, ClusterIP, DNS, sole-path failure, and recovery verified")
	// Exercise the installed production reader with the guest's actual Windows
	// PowerShell, whose JSON array enumeration differs from host PowerShell 7.
	if err := windows.Put(ctx, `C:\LabQualification\checkpoint-shape.ps1`, 0600, []byte(windowsRouteCheckpointShape)); err != nil {
		t.Fatal(err)
	}
	t.Log(string(run(windows, "powershell.exe", "-NoProfile", "-NonInteractive", "-File", `C:\LabQualification\checkpoint-shape.ps1`, "-Source", `C:\CalicoWindows\libs\calico\management_routes.ps1`)))
	if workload != nil {
		t.Log("running pinned Kubernetes consumer qualification")
		if err := linux.Put(ctx, "/usr/local/bin/kubernetes-workload", 0755, workload); err != nil {
			t.Fatal(err)
		}
		directory := fmt.Sprintf("/var/tmp/kubernetes-consumer-%d", time.Now().UnixNano())
		t.Logf("persistent guest workload evidence: %s", directory)
		r := exec(linux, 38*time.Minute, workloadCommand(directory, "/usr/local/bin/kubernetes-workload", workloadArgs)...)
		t.Logf("consumer qualification: %s\n%s", r.Stdout, r.Stderr)
		marker := os.Getenv("LABCONTAINERS_KUBERNETES_WORKLOAD_SUCCESS")
		found := false
		for _, line := range strings.Split(string(r.Stdout), "\n") {
			if strings.TrimSpace(line) == marker {
				found = true
			}
		}
		if r.ExitCode != 0 || !found {
			t.Fatalf("consumer qualification did not complete: exit=%d marker=%v", r.ExitCode, found)
		}
		t.Log(string(run(windows, psArgs(windowsServiceRouteAssert)...)))
		if crashVerify == "1" {
			plan, err := readConsumerCrashPlan(string(r.Stdout))
			if err != nil {
				t.Fatal(err)
			}
			runKubernetesCrashConsumer(t, ctx, c, lab.ID(), workload, plan.Args, plan.Success)
		}
		if vyosImage != "" {
			// Prefix replacement or crash recovery can rebind HNS after the
			// earlier WAN checks. Direct LAN consumer success does not prove
			// the ToR learned the new prefixes or can still reach the pods.
			// After a hard Windows crash, IPv6 mesh readback can complete
			// before node-service.ps1's 30s Invoke-BgpPeerReconnectIfNeeded
			// cycle finishes reconnecting passive IPv4 BGP peers and
			// installing remote pod routes into ActiveStore.
			wait(windows, 2*time.Minute, psArgs(`if((Get-Service RemoteAccess).Status -ne 'Running'){throw 'RemoteAccess not running'}
$peers=@(Get-BgpPeer); if($peers.Count -eq 0 -or @($peers | Where-Object { $_.ConnectivityStatus -ne 'Connected' }).Count -gt 0){throw 'BGP peers still converging'}
if(@(Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.DestinationPrefix -like '10.244.*' -and $_.NextHop -ne '0.0.0.0' }).Count -eq 0){throw 'remote IPv4 pod route not yet installed'}`)...)
			wait(linux, 5*time.Minute, "k0s", "kubectl", "wait", "--for=condition=Ready", "pod/hc-linux", "pod/hc-windows", "--timeout=10s")
			health("post-consumer WAN convergence", true)
			verifyToR()
		}
	}
	if vyosImage != "" {
		t.Log("VYOS_BGP_WAN_COMPLETE")
	}
}

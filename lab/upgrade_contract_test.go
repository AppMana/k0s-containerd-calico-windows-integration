package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appmana/labcontainers/pkg/components"
	"github.com/projectcalico/calico/windows-adapter/pkg/deploy"
	"github.com/srl-labs/containerlab/links"
	"github.com/srl-labs/containerlab/types"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

const testDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

func testUpgradeStack(t *testing.T, lock, kubernetes string) upgradeStack {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "sources", "calico", "windows-adapter", "releases", lock))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	release, err := deploy.ReadRelease(f)
	if err != nil {
		t.Fatal(err)
	}
	pin := func(repository string) components.Component { return components.Component{Reference: repository + "@" + testDigest} }
	return upgradeStack{Release: release, Set: components.Set{Name: kubernetes, Components: map[string]components.Component{
		"k0s":        {Version: "v" + kubernetes + "+k0s.1", SHA256: strings.Repeat("a", 64), File: "k0s-v" + kubernetes + "+k0s.1-amd64"},
		"kubernetes": {Version: kubernetes}, "coreDNS": pin("example.test/coredns"), "envoy": pin("example.test/envoy"),
		"linuxPause": pin("example.test/pause"), "windowsPause": pin("example.test/windows-pause"),
	}}}
}

func TestUpgradeTopologyDeclaresEveryAttachment(t *testing.T) {
	vm := func(image string) *types.NodeDefinition {
		return &types.NodeDefinition{Kind: "generic_vm", Image: image, NetworkMode: "none"}
	}
	for _, controllers := range []int{1, 3} {
		nodes := upgradeLinuxNodes(controllers)
		config, ports, wan := upgradeTopology(nodes, vm, "linux:test", "windows:test", "vyos:test", "wan:test", "/operator", "172.31.250.0/24")
		if len(ports) != controllers+3 || wan != "eth"+string(rune('0'+controllers+3)) {
			t.Fatalf("%d controllers: ports %v wan %s", controllers, ports, wan)
		}
		seen := map[string]bool{}
		for _, link := range config.Topology.Links {
			for _, endpoint := range link.Link.(*links.LinkVEthRaw).Endpoints {
				if endpoint.Node == "gateway" {
					continue
				}
				// A guest restored from a checkpoint must find the adapters
				// its saved configuration names.
				if endpoint.MAC == "" || seen[endpoint.MAC] {
					t.Fatalf("%s:%s has no unique declared MAC", endpoint.Node, endpoint.Iface)
				}
				seen[endpoint.MAC] = true
			}
		}
		for name, node := range config.Topology.Nodes {
			if (name == "gateway") != (node.NetworkMode == "bridge") {
				t.Fatalf("%s network mode %q: only the WAN gateway has an external attachment", name, node.NetworkMode)
			}
		}
		if config.Topology.Nodes["operator"].Binds[0] != "/operator:/stage:ro" {
			t.Fatal("the operator's inputs must be read-only")
		}
		extensions := upgradeNodeExtensions(nodes)
		if len(extensions) != controllers+2 || extensions["operator"] != nil || len(extensions[nodes[controllers-1].Name].Disks) != 1 {
			t.Fatalf("extensions: %v", extensions)
		}
		commands := upgradeToRConfiguration(ports, nodes)
		joined := map[string]bool{}
		for _, command := range commands {
			path := strings.Join(command.Path, " ")
			joined[path] = true
			if command.Operation != "set" || (strings.HasPrefix(path, "protocols static route ") && path != "protocols static route 0.0.0.0/0 next-hop 198.18.0.1") {
				t.Fatalf("unexpected router configuration: %s %s", command.Operation, path)
			}
			if strings.HasPrefix(path, "nat source rule 100 source address ") && path != "nat source rule 100 source address 192.0.2.0/24" {
				t.Fatal("NAT hides pod masquerade failures")
			}
		}
		if joined["interfaces bridge br0 member interface "+ports[len(ports)-1]] {
			t.Fatal("the WAN port is bridged into the node network")
		}
		for _, node := range nodes {
			if !joined["protocols bgp neighbor "+node.IPv4+" address-family ipv4-unicast"] || !joined["protocols bgp neighbor "+node.IPv6+" address-family ipv6-unicast"] {
				t.Fatalf("router does not peer with %s", node.Name)
			}
		}
		if !joined["protocols bgp neighbor 192.0.2.20 remote-as 64512"] {
			t.Fatal("router does not peer with the Windows node")
		}
	}
}

func TestUpgradeDocumentsDifferByVersionImagesAndCarriedSettings(t *testing.T) {
	nodes := upgradeLinuxNodes(3)
	from := testUpgradeStack(t, "k0s-1.36.4-calico-3.32.3-506bafe.json", "1.36.4")
	to := testUpgradeStack(t, "k0s-1.37.2-calico-3.33.0-7ed1bfa.json", "1.37.2")
	before, err := upgradeClusterDocument(from, nodes, upgradeFromDeltas(), "/stage")
	if err != nil {
		t.Fatal(err)
	}
	after, err := upgradeClusterDocument(to, nodes, upgradeToDeltas(), "/stage")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"version: 1.36.4+k0s.1", "k0sBinaryPath: /stage/k0s-v1.36.4+k0s.1-amd64", "mtu: 1450", "maxContainerRestartPeriod: 1s", "IPv6podCIDR: 2001:db8:100::/57",
		strings.TrimPrefix(from.Release.CalicoNode.Reference, "ghcr.io/appmana/node@"), strings.TrimPrefix(from.Release.KubeProxyWindows.Reference, "ghcr.io/appmana/kube-proxy@"), "default_pull_policy: Never"} {
		if !strings.Contains(string(before), want) {
			t.Fatalf("FROM document lacks %q:\n%s", want, before)
		}
	}
	for _, want := range []string{"version: 1.37.2+k0s.1", "mtu: 1500", "maxContainerRestartPeriod: 30s", "eventRecordQPS: 50", "FELIX_LOGSEVERITYSCREEN: Error", "IPv6podCIDR: 2001:db8:100::/56",
		strings.TrimPrefix(to.Release.CalicoNode.Reference, "ghcr.io/appmana/node@"), strings.TrimPrefix(to.Release.KubeProxyWindows.Reference, "ghcr.io/appmana/kube-proxy@")} {
		if !strings.Contains(string(after), want) {
			t.Fatalf("TO document lacks %q:\n%s", want, after)
		}
	}
	if strings.Contains(string(before), "eventRecordQPS") || strings.Contains(string(before), "LOGSEVERITY") {
		t.Fatal("FROM document already carries the TO settings")
	}
	// The apply script restarts every indented "address:" of the document.
	var hosts []string
	for _, line := range strings.Split(string(after), "\n") {
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "address:") && line != trimmed {
			hosts = append(hosts, strings.TrimSpace(strings.TrimPrefix(trimmed, "address:")))
		}
	}
	if strings.Join(hosts, ",") != "192.0.2.10,192.0.2.11,192.0.2.12" {
		t.Fatalf("the document's address lines are not exactly its hosts: %v", hosts)
	}
	var document struct {
		Spec struct {
			Hosts []struct {
				Role         string
				NoTaints     bool
				InstallFlags []string
			}
		}
	}
	if err := yaml.Unmarshal(after, &document); err != nil {
		t.Fatal(err)
	}
	for i, host := range document.Spec.Hosts {
		flags := strings.Join(host.InstallFlags, " ")
		if host.Role != "controller+worker" || !strings.Contains(flags, "--disable-components=konnectivity-server,metrics-server") || !strings.Contains(flags, "--node-ip="+nodes[i].IPv4+","+nodes[i].IPv6) {
			t.Fatalf("host %d: %+v", i, host)
		}
	}
}

func TestKubeletScriptTakesOnlyTheLabsAddresses(t *testing.T) {
	script := "# Gather necessary information\r\n$cluster_dns = \"10.0.0.10\"\r\n$subnetPrefix = \"10.9.8\"\r\n\r\nfunction Resolve { $_.IPAddress -like \"$subnetPrefix.*\" }\r\nclusterDNS:\r\n  - \"$cluster_dns\"\r\n"
	got, err := siteKubeletScript([]byte(script), "10.96.0.10", "192.0.2")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(`"10.0.0.10"`, `"10.96.0.10"`, `"10.9.8"`, `"192.0.2"`).Replace(script)
	if string(got) != want {
		t.Fatalf("changed more than the two assignments:\n%q\n%q", got, want)
	}
	for _, broken := range []string{
		strings.Replace(script, `$cluster_dns = "10.0.0.10"`, `$cluster_dns = Get-Dns`, 1),
		script + "$subnetPrefix = \"10.1.1\"\n",
		strings.Replace(script, "$subnetPrefix = \"10.9.8\"\r\n", "", 1),
	} {
		if _, err := siteKubeletScript([]byte(broken), "10.96.0.10", "192.0.2"); err == nil {
			t.Fatalf("accepted a script with a different shape:\n%s", broken)
		}
	}
}

func TestUpgradeWorkloadsSurviveADrainAsRealWorkloadsDo(t *testing.T) {
	sets, services := 0, 0
	for _, object := range upgradeWorkloads(networkProbeWindowsImage) {
		switch o := object.(type) {
		case *appsv1.StatefulSet:
			sets++
			if len(o.Spec.Template.Spec.Volumes) != 0 || o.Spec.Template.Spec.NodeSelector["kubernetes.io/hostname"] == "" {
				t.Fatalf("%s must be schedulable to one node and hold nothing a drain refuses to delete", o.Name)
			}
		case *v1.Service:
			services++
		case *v1.Pod:
			t.Fatalf("a bare pod %s blocks a node drain", o.Name)
		}
	}
	if sets != 2 || services != 6 {
		t.Fatalf("%d StatefulSets and %d Services", sets, services)
	}
	targets := upgradeProbeTargets(map[string]string{"web-linux-svc": "10.96.1.1", "web-windows-svc": "10.96.1.2"}, "192.0.2.10")
	clients, err := upgradeProbeClients(upgradeLinuxNodes(3), networkProbeWindowsImage, targets)
	if err != nil || len(clients) != 4 {
		t.Fatalf("%d clients: %v", len(clients), err)
	}
	for _, object := range clients {
		ds := object.(*appsv1.DaemonSet)
		spec := ds.Spec.Template.Spec
		if spec.Volumes[0].HostPath == nil || spec.HostNetwork {
			t.Fatalf("%s must measure from the pod network and keep its samples on the host", ds.Name)
		}
		if (ds.Name == "probe-windows") != (spec.Containers[0].Command[0] == "powershell.exe") {
			t.Fatalf("%s runs %v", ds.Name, spec.Containers[0].Command[:1])
		}
	}
	names := map[string]bool{}
	for _, target := range targets {
		names[target.Name] = true
	}
	for _, path := range []string{"pod-linux", "pod-windows", "clusterip-linux", "clusterip-windows", "nodeport-linux-node-to-windows-pod", "nodeport-windows-node-to-linux-pod", "dns", "wan"} {
		if !names[path] {
			t.Fatalf("path %s is not measured", path)
		}
	}
}

func TestUpgradeInputsMustBeExplicit(t *testing.T) {
	env := map[string]string{}
	if _, err := readUpgradeInputs(context.Background(), func(key string) string { return env[key] }); err == nil {
		t.Fatal("ran without component sets")
	}
}

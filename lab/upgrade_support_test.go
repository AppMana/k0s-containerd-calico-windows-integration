package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/artifact"
	"github.com/appmana/labcontainers/pkg/components"
	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
	matrix "github.com/appmana/labcontainers/pkg/kubernetes"
	k0s "github.com/appmana/labcontainers/pkg/kubernetes/k0s"
	"github.com/appmana/labcontainers/pkg/kubernetes/k0sctl"
	"github.com/appmana/labcontainers/pkg/network/vyos"
	"github.com/appmana/labcontainers/pkg/probe"
	winprovision "github.com/appmana/labcontainers/pkg/windows"
	native "github.com/k0sproject/k0s/pkg/apis/k0s/v1beta1"
	"github.com/projectcalico/calico/windows-adapter/pkg/deploy"
	"github.com/srl-labs/containerlab/core"
	"github.com/srl-labs/containerlab/links"
	"github.com/srl-labs/containerlab/types"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// The in-place upgrade lab. A cluster is installed on one component set by
// the operator's own tooling (k0sctl over SSH from an operator workstation on
// the node network, a standalone kubelet and container runtime on Windows
// installed by the deployment's node scripts), carries long-lived workloads,
// and is then moved to a second component set by the same tooling while
// in-cluster loops measure every traffic path.

const (
	upgradeOperatorAddress = "192.0.2.5"
	upgradeWindowsAddress  = "192.0.2.20"
	// The account the operator's apply script logs in to every Linux host as.
	upgradeOperatorUser = "administrator"
	upgradeDeployDir    = `C:\LabDeployment`
	upgradeProbeDirUnix = "/var/log/lab-probe"
	upgradeProbeDirWin  = `C:\lab-probe`
	upgradeLinuxImage   = "docker.io/nicolaka/netshoot@sha256:34eeca872db74067b1ed7fdc6201f278578bf57df7bd3081e99b5097a28464b5"
)

// upgradeLinuxNode is one Linux controller+worker VM.
type upgradeLinuxNode struct{ Name, IPv4, IPv6 string }

func upgradeLinuxNodes(controllers int) []upgradeLinuxNode {
	var nodes []upgradeLinuxNode
	for i := 0; i < controllers; i++ {
		name := "linux"
		if i > 0 {
			name = fmt.Sprintf("linux%d", i+1)
		}
		nodes = append(nodes, upgradeLinuxNode{Name: name, IPv4: fmt.Sprintf("192.0.2.%d", 10+i), IPv6: fmt.Sprintf("fd00:10::%d", 10+i)})
	}
	return nodes
}

// upgradeStack is one side of the transition: the component set and the
// release lock it names.
type upgradeStack struct {
	Set     components.Set
	Release deploy.Release
}

func readUpgradeStack(ctx context.Context, path, digest string) (upgradeStack, error) {
	var stack upgradeStack
	set, err := components.Read(ctx, path, digest)
	if err != nil {
		return stack, err
	}
	stack.Set = set
	lock, err := set.Get("releaseLock")
	if err != nil {
		return stack, err
	}
	if filepath.Base(lock.File) != lock.File {
		return stack, fmt.Errorf("release lock %q must be a file name under the adapter's releases", lock.File)
	}
	data, err := artifact.ReadFile(ctx, filepath.Join("..", "sources", "calico", "windows-adapter", "releases", lock.File), lock.SHA256)
	if err != nil {
		return stack, fmt.Errorf("release lock: %w", err)
	}
	stack.Release, err = deploy.ReadRelease(strings.NewReader(string(data)))
	if err != nil {
		return stack, err
	}
	for _, name := range []string{"k0s", "kubernetes", "etcd", "linuxContainerd", "windowsKubelet", "windowsContainerd", "coreDNS", "envoy", "linuxPause", "windowsPause", "calicoWindowsAdapter"} {
		if _, err := set.Get(name); err != nil {
			return stack, err
		}
	}
	if "v"+set.Components["kubernetes"].Version != stack.Release.KubernetesVersion || set.Components["windowsKubelet"].Version != set.Components["kubernetes"].Version {
		return stack, fmt.Errorf("%s: Kubernetes, Windows kubelet and release lock versions disagree", set.Name)
	}
	return stack, nil
}

// upgradeDeltas are configuration changes an upgrade carries besides the
// version, so the apply is exercised as more than an image swap.
type upgradeDeltas struct {
	CalicoMTU         int
	CrashLoopBackOff  string
	EventRecordQPS    int
	CalicoLogSeverity string
	IPv6PodCIDR       string
}

func upgradeFromDeltas() upgradeDeltas {
	return upgradeDeltas{CalicoMTU: 1450, CrashLoopBackOff: "1s", IPv6PodCIDR: "2001:db8:100::/57"}
}

func upgradeToDeltas() upgradeDeltas {
	return upgradeDeltas{CalicoMTU: 1500, CrashLoopBackOff: "30s", EventRecordQPS: 50, CalicoLogSeverity: "Error", IPv6PodCIDR: "2001:db8:100::/56"}
}

func upgradeImage(c components.Component) *native.ImageSpec {
	return &native.ImageSpec{Image: c.Repository(), Version: "pinned@" + c.Digest()}
}

// upgradeClusterConfig is the cluster configuration for one stack. It never
// sets spec.api.address: the operator's apply script treats every indented
// "address:" line of the cluster document as a host to restart.
func upgradeClusterConfig(stack upgradeStack, nodes []upgradeLinuxNode, deltas upgradeDeltas) (*native.ClusterConfig, error) {
	inputs, err := stack.Release.K0sImages(true)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(inputs)
	if err != nil {
		return nil, err
	}
	images := &native.ClusterImages{}
	if err := json.Unmarshal(raw, images); err != nil {
		return nil, err
	}
	set := stack.Set.Components
	images.DefaultPullPolicy = "Never"
	images.Pause, images.CoreDNS = upgradeImage(set["linuxPause"]), upgradeImage(set["coreDNS"])
	if images.Windows == nil {
		images.Windows = &native.WindowsImageSpec{}
	}
	images.Windows.Pause = upgradeImage(set["windowsPause"])
	dnsPatch, err := json.Marshal(&v1.ConfigMap{Data: map[string]string{"Corefile": upgradeCorefile}})
	if err != nil {
		return nil, err
	}
	profile := map[string]any{"crashLoopBackOff": map[string]any{"maxContainerRestartPeriod": deltas.CrashLoopBackOff}}
	if deltas.EventRecordQPS != 0 {
		profile["eventRecordQPS"] = deltas.EventRecordQPS
	}
	profileRaw, err := json.Marshal(profile)
	if err != nil {
		return nil, err
	}
	sans := []string{"127.0.0.1", "::1"}
	for _, node := range nodes {
		sans = append(sans, node.IPv4)
	}
	calico := &native.Calico{MTU: deltas.CalicoMTU, VxlanVNI: 4096, VxlanPort: 4789, IPAutodetectionMethod: "cidr=192.0.2.0/24", IPv6AutodetectionMethod: qualificationIPv6Autodetection}
	if deltas.CalicoLogSeverity != "" {
		calico.EnvVars = map[string]string{"FELIX_LOGSEVERITYSCREEN": deltas.CalicoLogSeverity, "BGP_LOGSEVERITYSCREEN": deltas.CalicoLogSeverity}
	}
	config := &native.ClusterConfig{TypeMeta: metav1.TypeMeta{APIVersion: native.ClusterConfigAPIVersion, Kind: native.ClusterConfigKind}, Spec: &native.ClusterSpec{
		API: &native.APISpec{SANs: sans}, Images: images,
		WorkerProfiles: native.WorkerProfiles{{Name: "default", Config: &runtime.RawExtension{Raw: profileRaw}}},
		Network: &native.Network{PodCIDR: "10.244.0.0/16", ServiceCIDR: "10.96.0.0/12", Calico: calico,
			DualStack:              native.DualStack{Enabled: true, IPv6PodCIDR: deltas.IPv6PodCIDR, IPv6ServiceCIDR: "fd00:96::/108"},
			NodeLocalLoadBalancing: &native.NodeLocalLoadBalancing{Enabled: true, Type: native.NllbTypeEnvoyProxy, EnvoyProxy: &native.EnvoyProxy{Image: upgradeImage(set["envoy"])}},
			CoreDNS:                &native.CoreDNS{Patches: native.Patches{{Target: native.PatchTarget{Kind: "ConfigMap", Name: "coredns", Namespace: "kube-system"}, Patch: native.PatchSpec{Type: native.MergePatchType, Content: string(dnsPatch)}}}},
		},
	}}
	selection := matrix.Selection{Distribution: matrix.DistributionK0s, KubernetesVersion: set["kubernetes"].Version, CNI: matrix.CNICalicoBGP,
		DistributionBinary: matrix.ArtifactPin{Version: set["k0s"].Version, SHA256: set["k0s"].SHA256}}
	if err := k0s.ConfigureNetwork(config, selection); err != nil {
		return nil, err
	}
	return config, nil
}

// No upstream DNS exists in the isolated topology.
const upgradeCorefile = `.:53 {
    errors
    health
    ready
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
        ttl 5
    }
    prometheus :9153
    cache 5
    reload
    loadbalance
}
`

// upgradeClusterDocument is the document the operator applies for a stack.
// binaryDir is where the operator workstation holds the k0s binaries.
func upgradeClusterDocument(stack upgradeStack, nodes []upgradeLinuxNode, deltas upgradeDeltas, binaryDir string) ([]byte, error) {
	config, err := upgradeClusterConfig(stack, nodes, deltas)
	if err != nil {
		return nil, err
	}
	binary := stack.Set.Components["k0s"]
	cluster := k0sctl.Cluster{Name: "upgrade-lab", Version: strings.TrimPrefix(binary.Version, "v"), BinaryPath: binaryDir + "/" + binary.File, Config: config}
	for _, node := range nodes {
		cluster.Hosts = append(cluster.Hosts, k0sctl.Host{Address: node.IPv4, User: upgradeOperatorUser, Role: k0sctl.ControllerWorker, NoTaints: true, InstallFlags: []string{
			"--disable-components=konnectivity-server,metrics-server",
			"--kubelet-extra-args=--node-ip=" + node.IPv4 + "," + node.IPv6,
		}})
	}
	return cluster.YAML()
}

// upgradeTopology is the fresh qualification's routed topology with any
// number of Linux controllers and an operator workstation on the node
// network. Every guest NIC has a declared MAC, so a lab restored from a
// checkpoint in a later session presents the same adapters to its guests.
func upgradeTopology(nodes []upgradeLinuxNode, vm func(string) *types.NodeDefinition, linuxImage, windowsImage, vyosImage, wanImage, operatorDir, wanSubnet string) (*core.Config, []string, string) {
	external := true
	config := &core.Config{
		Mgmt: &types.MgmtNet{Network: fmt.Sprintf("lc-wan-%d", time.Now().UnixNano()), IPv4Subnet: wanSubnet, ExternalAccess: &external},
		Topology: &types.Topology{Nodes: map[string]*types.NodeDefinition{
			"windows": vm(windowsImage),
			"tor":     {Kind: "generic_vm", Image: vyosImage, ImagePullPolicy: "Never", NetworkMode: "none"},
			"gateway": {Kind: "linux", Image: wanImage, NetworkMode: "bridge", ImagePullPolicy: "Never", Sysctls: map[string]string{"net.ipv4.ip_forward": "1"},
				Entrypoint: "/bin/sh", Cmd: "-ec '" + strings.ReplaceAll(vyosWANStartup, "'", "'\"'\"'") + "'"},
			// The operator workstation: on the node network like an operator's
			// machine, with what that machine holds bound read-only.
			"operator": {Kind: "linux", Image: wanImage, NetworkMode: "none", ImagePullPolicy: "Never", Binds: []string{operatorDir + ":/stage:ro"},
				Entrypoint: "/bin/sh", Cmd: "-ec '" + upgradeOperatorStartup + "'"},
		}},
	}
	port := 0
	var lan []string
	attach := func(node string) {
		port++
		mac := fmt.Sprintf("02:00:00:00:00:%02x", port)
		lan = append(lan, mac)
		config.Topology.Links = append(config.Topology.Links, &links.LinkDefinition{Link: &links.LinkVEthRaw{Endpoints: []*links.EndpointRaw{
			{Node: node, Iface: "eth1", MAC: fmt.Sprintf("02:00:00:00:01:%02x", port)}, {Node: "tor", Iface: fmt.Sprintf("eth%d", port), MAC: mac}}}})
	}
	for _, node := range nodes {
		config.Topology.Nodes[node.Name] = vm(linuxImage)
		attach(node.Name)
	}
	attach("windows")
	attach("operator")
	port++
	wan := fmt.Sprintf("02:00:00:00:00:%02x", port)
	config.Topology.Links = append(config.Topology.Links, &links.LinkDefinition{Link: &links.LinkVEthRaw{Endpoints: []*links.EndpointRaw{
		{Node: "tor", Iface: fmt.Sprintf("eth%d", port), MAC: wan}, {Node: "gateway", Iface: "eth1"}}}})
	return config, append(lan, wan), fmt.Sprintf("eth%d", port)
}

const upgradeOperatorStartup = `i=0; until ip link show eth1 >/dev/null 2>&1; do i=$((i+1)); test "$i" -lt 60 || exit 1; sleep 1; done; ip link set eth1 up; ip addr add ` + upgradeOperatorAddress + `/24 dev eth1; exec sleep infinity`

func upgradeNodeExtensions(nodes []upgradeLinuxNode) map[string]*labv1.NodeExtension {
	extensions := map[string]*labv1.NodeExtension{"windows": {Control: "qga"}, "tor": {Control: "qga"}}
	for _, node := range nodes {
		extensions[node.Name] = &labv1.NodeExtension{Control: "qga", Disks: []*labv1.Disk{{Name: "k0s-state", SizeBytes: 32 << 30}}}
	}
	return extensions
}

// upgradeToRConfiguration bridges every LAN port (the last port is the WAN)
// and peers with every cluster node. As in the fresh qualification, only
// node-source traffic is masqueraded and nothing but BGP routes pods.
func upgradeToRConfiguration(ports []string, nodes []upgradeLinuxNode) []vyos.Command {
	set := func(path ...string) vyos.Command { return vyos.Command{Operation: "set", Path: path} }
	wan := ports[len(ports)-1]
	commands := []vyos.Command{
		set("system", "host-name", "qualification-tor"),
		set("interfaces", "bridge", "br0", "address", "192.0.2.1/24"),
		set("interfaces", "bridge", "br0", "address", "fd00:10::1/64"),
		set("interfaces", "ethernet", wan, "address", "198.18.0.2/30"),
		set("interfaces", "ethernet", wan, "address", "2001:db8:ffff::2/64"),
		set("protocols", "static", "route", "0.0.0.0/0", "next-hop", "198.18.0.1"),
		set("nat", "source", "rule", "100", "outbound-interface", "name", wan),
		set("nat", "source", "rule", "100", "source", "address", "192.0.2.0/24"),
		set("nat", "source", "rule", "100", "translation", "address", "masquerade"),
		set("protocols", "bgp", "system-as", "64513"),
		set("protocols", "bgp", "parameters", "router-id", "192.0.2.1"),
		set("protocols", "bgp", "address-family", "ipv4-unicast", "network", "198.18.0.0/30"),
		set("protocols", "bgp", "address-family", "ipv6-unicast", "network", "2001:db8:ffff::/64"),
	}
	for _, port := range ports[:len(ports)-1] {
		commands = append(commands, set("interfaces", "bridge", "br0", "member", "interface", port))
	}
	peers := []upgradeLinuxNode{{IPv4: upgradeWindowsAddress, IPv6: "fd00:10::20"}}
	for _, peer := range append(append([]upgradeLinuxNode(nil), nodes...), peers...) {
		commands = append(commands,
			set("protocols", "bgp", "neighbor", peer.IPv4, "remote-as", "64512"),
			set("protocols", "bgp", "neighbor", peer.IPv4, "address-family", "ipv4-unicast"),
			set("protocols", "bgp", "neighbor", peer.IPv6, "remote-as", "64512"),
			set("protocols", "bgp", "neighbor", peer.IPv6, "address-family", "ipv6-unicast"))
	}
	return commands
}

func upgradeLinuxNetwork(mac string, node upgradeLinuxNode) string {
	return "[Match]\nMACAddress=" + mac + "\n[Link]\nRequiredForOnline=yes\n[Network]\nDHCP=no\nLinkLocalAddressing=ipv6\nIPv6AcceptRA=no\nIPForward=yes\nAddress=" + node.IPv4 + "/24\nAddress=" + node.IPv6 + "/64\n" +
		"[Route]\nDestination=10.96.0.0/12\nScope=link\n[Route]\nDestination=169.254.1.1/32\nScope=link\n[Route]\nDestination=0.0.0.0/0\nGateway=192.0.2.1\n"
}

// siteKubeletScript adapts a deployment's kubelet start script to the lab's
// addressing. The script hard-codes its site's cluster DNS address and node
// subnet prefix as two assignments; exactly those two values are replaced,
// and a script that no longer has exactly one of each is refused rather than
// run with another site's addresses.
func siteKubeletScript(script []byte, clusterDNS, subnetPrefix string) ([]byte, error) {
	out := string(script)
	for variable, value := range map[string]string{"cluster_dns": clusterDNS, "subnetPrefix": subnetPrefix} {
		pattern := regexp.MustCompile(`(?m)^(\$` + variable + `\s*=\s*)"[0-9.]+"(\s*)$`)
		if len(pattern.FindAllString(out, -1)) != 1 {
			return nil, fmt.Errorf("kubelet start script must assign $%s exactly once as a quoted address", variable)
		}
		out = pattern.ReplaceAllString(out, `${1}"`+value+`"${2}`)
	}
	return []byte(out), nil
}

// upgradeWorkloads are the long-lived workloads: one HTTP server per
// operating system as a StatefulSet (a stable name, and a controller, so a
// node drain evicts and reschedules it the way it does real workloads)
// behind headless, ClusterIP and NodePort Services.
func upgradeWorkloads(winImage string) []runtime.Object {
	var objects []runtime.Object
	one := int32(1)
	grace := int64(5)
	for index, name := range []string{"linux", "windows"} {
		server := networkProbeObjects(winImage)[2*index].(*v1.Pod).Spec.Containers[0]
		labels := map[string]string{"app": "web-" + name}
		port := []v1.ServicePort{{Port: 8080, TargetPort: intstr.FromInt32(8080)}}
		nodePort := []v1.ServicePort{{Port: 8080, TargetPort: intstr.FromInt32(8080), NodePort: int32(30081 + index)}}
		objects = append(objects,
			&appsv1.StatefulSet{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "StatefulSet"}, ObjectMeta: metav1.ObjectMeta{Name: "web-" + name, Namespace: "default"}, Spec: appsv1.StatefulSetSpec{
				ServiceName: "web-" + name, Replicas: &one, Selector: &metav1.LabelSelector{MatchLabels: labels},
				Template: v1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: v1.PodSpec{
					NodeSelector: map[string]string{"kubernetes.io/hostname": name}, TerminationGracePeriodSeconds: &grace, Containers: []v1.Container{server}}}}},
			&v1.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: metav1.ObjectMeta{Name: "web-" + name, Namespace: "default"}, Spec: v1.ServiceSpec{ClusterIP: v1.ClusterIPNone, Selector: labels, Ports: port}},
			&v1.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: metav1.ObjectMeta{Name: "web-" + name + "-svc", Namespace: "default"}, Spec: v1.ServiceSpec{Selector: labels, Ports: port}},
			&v1.Service{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"}, ObjectMeta: metav1.ObjectMeta{Name: "web-" + name + "-np", Namespace: "default"}, Spec: v1.ServiceSpec{Type: v1.ServiceTypeNodePort, Selector: labels, Ports: nodePort}})
	}
	return objects
}

// upgradeProbeTargets are the paths every client measures. The pod paths
// resolve the server's stable name on each attempt, so they follow a pod
// that a drain rescheduled; the DNS path isolates resolution itself.
func upgradeProbeTargets(clusterIPs map[string]string, firstLinux string) []probe.Target {
	return []probe.Target{
		{Name: "pod-linux", URL: "http://web-linux-0.web-linux.default.svc.cluster.local:8080/", Status: 200},
		{Name: "pod-windows", URL: "http://web-windows-0.web-windows.default.svc.cluster.local:8080/", Status: 200},
		{Name: "clusterip-linux", URL: "http://" + clusterIPs["web-linux-svc"] + ":8080/", Status: 200},
		{Name: "clusterip-windows", URL: "http://" + clusterIPs["web-windows-svc"] + ":8080/", Status: 200},
		{Name: "nodeport-linux-node-to-windows-pod", URL: "http://" + firstLinux + ":30082/", Status: 200},
		{Name: "nodeport-windows-node-to-linux-pod", URL: "http://" + upgradeWindowsAddress + ":30081/", Status: 200},
		{Name: "dns", DNSName: "web-linux-svc.default.svc.cluster.local", DNSServer: "10.96.0.10"},
		{Name: "wan", URL: "https://1.1.1.1/"},
	}
}

// upgradeProbeClients runs the measuring loops as DaemonSets, one per node:
// a drain leaves DaemonSet pods in place, so the loops keep measuring through
// the procedures that evict everything else. Samples go to a host directory
// and are read back over the guests' control channel, not through the API.
func upgradeProbeClients(nodes []upgradeLinuxNode, winImage string, targets []probe.Target) ([]runtime.Object, error) {
	var objects []runtime.Object
	directory := v1.HostPathDirectoryOrCreate
	client := func(source, script string, windows bool) runtime.Object {
		labels := map[string]string{"app": "probe-" + source}
		container := v1.Container{Name: "probe", Image: upgradeLinuxImage, ImagePullPolicy: v1.PullNever, Command: []string{"sh", "-c", script},
			VolumeMounts: []v1.VolumeMount{{Name: "samples", MountPath: "/probe"}}}
		host := upgradeProbeDirUnix
		if windows {
			host = upgradeProbeDirWin
			container.Image = winImage
			container.Command = winprovision.PowerShellCommand(script)
			container.VolumeMounts[0].MountPath = `C:\probe`
		}
		grace := int64(2)
		return &appsv1.DaemonSet{TypeMeta: metav1.TypeMeta{APIVersion: "apps/v1", Kind: "DaemonSet"}, ObjectMeta: metav1.ObjectMeta{Name: "probe-" + source, Namespace: "default"}, Spec: appsv1.DaemonSetSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: v1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: v1.PodSpec{
				NodeSelector: map[string]string{"kubernetes.io/hostname": source}, TerminationGracePeriodSeconds: &grace,
				Tolerations: []v1.Toleration{{Operator: v1.TolerationOpExists}}, Containers: []v1.Container{container},
				Volumes: []v1.Volume{{Name: "samples", VolumeSource: v1.VolumeSource{HostPath: &v1.HostPathVolumeSource{Path: host, Type: &directory}}}}}}}}
	}
	for _, node := range nodes {
		script, err := probe.Loop{Source: node.Name, Directory: "/probe", Interval: time.Second, Timeout: 2 * time.Second, Targets: targets}.Shell()
		if err != nil {
			return nil, err
		}
		objects = append(objects, client(node.Name, script, false))
	}
	script, err := probe.Loop{Source: "windows", Directory: `C:\probe`, Interval: time.Second, Timeout: 2 * time.Second, Targets: targets}.PowerShell()
	if err != nil {
		return nil, err
	}
	return append(objects, client("windows", script, true)), nil
}

// upgradeInputs are the explicit, hash-pinned inputs of a run.
type upgradeInputs struct {
	From, To                          upgradeStack
	OperatorDir, ScriptsDir, Evidence string
	ManifestsDir, Checkpoint          string
	Media                             string
	Controllers                       int
	ApplyScript                       []byte
	Snapshotter                       windowsSnapshotter
}

// windowsImages imports with the run's Windows snapshotter; a content-only
// import does not unpack.
func (in upgradeInputs) windowsImages(ctr string, noUnpack bool) runtimeimages.Images {
	return in.Snapshotter.images([]string{ctr, "--namespace", "k8s.io"}, !noUnpack)
}

// windowsConfig is the stage's containerd configuration for the run's
// Windows snapshotter.
func (in upgradeInputs) windowsConfig(base []byte) []byte {
	return in.Snapshotter.runtimeConfig(base)
}

func readUpgradeInputs(ctx context.Context, getenv func(string) string) (upgradeInputs, error) {
	var in upgradeInputs
	var err error
	if in.Snapshotter, err = readWindowsSnapshotter(getenv); err != nil {
		return in, err
	}
	if in.From, err = readUpgradeStack(ctx, getenv("LABCONTAINERS_UPGRADE_FROM"), getenv("LABCONTAINERS_UPGRADE_FROM_SHA256")); err != nil {
		return in, fmt.Errorf("FROM component set: %w", err)
	}
	if in.To, err = readUpgradeStack(ctx, getenv("LABCONTAINERS_UPGRADE_TO"), getenv("LABCONTAINERS_UPGRADE_TO_SHA256")); err != nil {
		return in, fmt.Errorf("TO component set: %w", err)
	}
	in.OperatorDir, in.ScriptsDir, in.Evidence = getenv("LABCONTAINERS_UPGRADE_OPERATOR"), getenv("LABCONTAINERS_UPGRADE_SCRIPTS"), getenv("LABCONTAINERS_UPGRADE_EVIDENCE")
	in.ManifestsDir, in.Checkpoint, in.Media = getenv("LABCONTAINERS_UPGRADE_MANIFESTS"), getenv("LABCONTAINERS_UPGRADE_CHECKPOINT"), getenv("LABCONTAINERS_CALICO_MEDIA")
	for name, path := range map[string]string{"operator directory": in.OperatorDir, "scripts directory": in.ScriptsDir, "evidence directory": in.Evidence, "media": in.Media} {
		if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
			return in, fmt.Errorf("an explicit absolute %s is required", name)
		}
	}
	for _, optional := range []string{in.ManifestsDir, in.Checkpoint} {
		if optional != "" && !filepath.IsAbs(optional) {
			return in, fmt.Errorf("%s must be absolute", optional)
		}
	}
	in.Controllers = 1
	switch getenv("LABCONTAINERS_UPGRADE_CONTROLLERS") {
	case "", "1":
	case "3":
		in.Controllers = 3
	default:
		return in, fmt.Errorf("LABCONTAINERS_UPGRADE_CONTROLLERS must be 1 or 3: an etcd cluster needs an odd quorum")
	}
	// The operator directory is bound into a guest as is; check the files
	// both sets pin in it before anything boots.
	for _, stack := range []upgradeStack{in.From, in.To} {
		for _, name := range []string{"k0s", "calicoWindowsAdapter"} {
			c := stack.Set.Components[name]
			if _, err := artifact.ReadFile(ctx, filepath.Join(in.OperatorDir, c.File), c.SHA256); err != nil {
				return in, fmt.Errorf("%s %s: %w", stack.Set.Name, name, err)
			}
		}
	}
	in.ApplyScript, err = os.ReadFile(filepath.Join(in.OperatorDir, "update-k0s-config.sh"))
	if err != nil {
		return in, fmt.Errorf("operator apply script: %w", err)
	}
	return in, nil
}

func upgradeSHA256(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// mediaFiles lists the non-empty files in the Joliet namespace, the one Windows mounts.
func mediaFiles(path string) (map[string]bool, error) {
	out, err := exec.Command("isoinfo", "-J", "-f", "-i", path).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("inspect Windows-visible offline media: %w: %s", err, out)
	}
	longOut, err := exec.Command("isoinfo", "-J", "-l", "-i", path).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("inspect Windows-visible offline media sizes: %w: %s", err, longOut)
	}
	for _, line := range strings.Split(string(longOut), "\n") {
		if strings.HasPrefix(line, "-") {
			if fields := strings.Fields(line); len(fields) >= 5 && fields[4] == "0" {
				return nil, fmt.Errorf("Windows-visible offline input is empty (0 bytes): %s", fields[len(fields)-1])
			}
		}
	}
	visible := map[string]bool{}
	for _, name := range strings.Split(string(out), "\n") {
		visible[strings.TrimSpace(name)] = true
	}
	return visible, nil
}

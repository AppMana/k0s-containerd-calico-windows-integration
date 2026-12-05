package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	native "github.com/k0sproject/k0s/pkg/apis/k0s/v1beta1"
	v1 "k8s.io/api/core/v1"
)

func TestK0sCandidateInputsAreExplicitAndVerified(t *testing.T) {
	if c, err := readK0sCandidate(context.Background(), func(string) string { return "" }); err != nil || c != nil {
		t.Fatal(c, err)
	}
	dir := t.TempDir()
	source := strings.Repeat("ab", 20)
	valid := k0sCandidate{Version: stockK0sVersion + ".appmana." + source[:7], SourceRevision: source, LinuxSHA256: strings.Repeat("1", 64), WindowsSHA256: strings.Repeat("2", 64)}
	read := func(value any) (*k0sCandidate, error) {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "k0s-candidate.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		hash := fmt.Sprintf("%x", sha256.Sum256(data))
		return readK0sCandidate(context.Background(), func(key string) string {
			switch key {
			case "LABCONTAINERS_K0S_CANDIDATE":
				return path
			case "LABCONTAINERS_K0S_CANDIDATE_SHA256":
				return hash
			}
			return ""
		})
	}
	candidate, err := read(valid)
	if err != nil {
		t.Fatal(err)
	}
	tuple := qualificationCandidate("calico-bgp")
	if err := candidate.apply(&tuple); err == nil {
		t.Fatal("a candidate must only replace the stock-declarative k0s release")
	}
	if err := useStockBGP(&tuple); err != nil {
		t.Fatal(err)
	}
	if err := candidate.apply(&tuple); err != nil {
		t.Fatal(err)
	}
	if tuple.Linux.DistributionBinary.Version != valid.Version || tuple.Linux.DistributionBinary.SHA256 != valid.LinuxSHA256 ||
		tuple.WindowsBinary.Version != valid.Version || tuple.WindowsBinary.SHA256 != valid.WindowsSHA256 ||
		tuple.Linux.DistributionBinary.SourceRevision != source || tuple.WindowsBinary.SourceRevision != source {
		t.Fatalf("candidate not pinned: %+v %+v", tuple.Linux.DistributionBinary, tuple.WindowsBinary)
	}
	for _, change := range []func(*k0sCandidate){
		func(v *k0sCandidate) { v.Version = stockK0sVersion },
		func(v *k0sCandidate) { v.Version = "v1.36.4+k0s.1.appmana." + source[:7] },
		func(v *k0sCandidate) { v.Version = stockK0sVersion + ".appmana.nllb.4" },
		func(v *k0sCandidate) { v.SourceRevision = strings.Repeat("cd", 20) },
		func(v *k0sCandidate) { v.LinuxSHA256 = "" },
		func(v *k0sCandidate) { v.WindowsSHA256 = strings.Repeat("Z", 64) },
	} {
		v := valid
		change(&v)
		c, err := read(v)
		if err == nil {
			stock := qualificationCandidate("calico-bgp")
			if err := useStockBGP(&stock); err != nil {
				t.Fatal(err)
			}
			err = c.apply(&stock)
		}
		if err == nil {
			t.Fatalf("accepted invalid candidate: %+v", v)
		}
	}
	if _, err := read(map[string]string{"version": valid.Version, "unexpected": "field"}); err == nil {
		t.Fatal("accepted unknown field")
	}
}

func TestImageVolumeWritableEnablesOnlyTheKubeletGate(t *testing.T) {
	config := &native.ClusterConfig{Spec: &native.ClusterSpec{}}
	enableImageVolumeWritable(config)
	want := native.FeatureGates{{Name: "ImageVolumeWritable", Enabled: true, Components: []string{"kubelet"}}}
	got, _ := json.Marshal(config.Spec.FeatureGates)
	expected, _ := json.Marshal(want)
	if string(got) != string(expected) {
		t.Fatalf("feature gates %s, want %s", got, expected)
	}
	if v, found := config.Spec.FeatureGates.AsMap("kubelet")["ImageVolumeWritable"]; !found || !v {
		t.Fatal("kubelet gate not enabled")
	}
	if _, found := config.Spec.FeatureGates.AsMap("kube-apiserver")["ImageVolumeWritable"]; found {
		t.Fatal("the gate is kubelet-only")
	}
}

func TestImageVolumeWorkloads(t *testing.T) {
	for _, tc := range []struct {
		os, image, volume, scratch, pristine string
	}{
		{"linux", upgradeLinuxImage, imageVolumeLinuxImage, "/scratch", "/pristine"},
		{"windows", networkProbeWindowsImage, imageVolumeWindowsImage, `C:\scratch`, `C:\pristine`},
	} {
		t.Run(tc.os, func(t *testing.T) {
			d := imageVolumeDeployment(tc.os, tc.image, tc.volume)
			if d.Name != "iv-"+tc.os || *d.Spec.Replicas != 1 || d.Spec.Template.Spec.NodeSelector["kubernetes.io/os"] != tc.os {
				t.Fatalf("unexpected deployment: %+v", d.ObjectMeta)
			}
			volumes := map[string]v1.Volume{}
			for _, v := range d.Spec.Template.Spec.Volumes {
				volumes[v.Name] = v
			}
			for _, name := range []string{"scratch", "pristine"} {
				v, ok := volumes[name]
				if !ok || v.Image == nil || v.Image.Reference != tc.volume || v.Image.PullPolicy != v1.PullNever {
					t.Fatalf("volume %s: %+v", name, v)
				}
			}
			containers := d.Spec.Template.Spec.Containers
			if len(containers) != 2 || containers[0].Name != "writer" || containers[1].Name != "peer" {
				t.Fatalf("containers: %+v", containers)
			}
			mounts := func(c v1.Container) map[string]v1.VolumeMount {
				m := map[string]v1.VolumeMount{}
				for _, vm := range c.VolumeMounts {
					m[vm.Name] = vm
				}
				return m
			}
			writer, peer := mounts(containers[0]), mounts(containers[1])
			if w := writer["scratch"]; w.ReadOnly || w.MountPath != tc.scratch {
				t.Fatalf("writer scratch: %+v", w)
			}
			if p := writer["pristine"]; !p.ReadOnly || p.MountPath != tc.pristine {
				t.Fatalf("writer pristine: %+v", p)
			}
			if p := peer["scratch"]; p.ReadOnly || p.MountPath != tc.scratch {
				t.Fatalf("peer scratch: %+v", p)
			}
			if _, ok := peer["pristine"]; ok {
				t.Fatal("peer mounts only the shared writable volume")
			}
			for _, c := range containers {
				if c.Image != tc.image || c.ImagePullPolicy != v1.PullNever {
					t.Fatalf("container %s image: %s %s", c.Name, c.Image, c.ImagePullPolicy)
				}
			}
		})
	}
}

func TestParseImageVolumeMeasurements(t *testing.T) {
	got, err := parseImageVolumeMeasurements("noise\nIV_COPYUP_WRITE_US=1500000\r\nIV_REWRITE_US=40\nIV_FILE=C:\\scratch\\x.dll\n")
	if err != nil {
		t.Fatal(err)
	}
	if got["IV_COPYUP_WRITE_US"] != "1500000" || got["IV_REWRITE_US"] != "40" || got["IV_FILE"] != `C:\scratch\x.dll` || len(got) != 3 {
		t.Fatalf("%v", got)
	}
	if _, err := parseImageVolumeMeasurements("IV_A=1\nIV_A=2\n"); err == nil {
		t.Fatal("accepted a repeated measurement")
	}
	if _, err := parseImageVolumeMeasurements("nothing\n"); err == nil {
		t.Fatal("accepted output without measurements")
	}
}

func TestImageVolumeLinuxImageScriptWritesAnOCIArchive(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "build")
	if out, err := exec.Command("sh", "-ec", imageVolumeLinuxImageScript, "build", dir, "1", imageVolumeLinuxImage).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "image.tar" {
		t.Fatalf("build directory holds %v (%v)", entries, err)
	}
	layout := filepath.Join(t.TempDir(), "layout")
	if err := os.Mkdir(layout, 0755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("tar", "-xf", filepath.Join(dir, "image.tar"), "-C", layout).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	type descriptor struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Size        int64             `json:"size"`
		Annotations map[string]string `json:"annotations"`
	}
	blob := func(d descriptor, v any) []byte {
		data, err := os.ReadFile(filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(d.Digest, "sha256:")))
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("sha256:%x", sha256.Sum256(data)); got != d.Digest || int64(len(data)) != d.Size {
			t.Fatalf("blob %s has digest %s and %d bytes", d.Digest, got, len(data))
		}
		if v != nil {
			if err := json.Unmarshal(data, v); err != nil {
				t.Fatal(err)
			}
		}
		return data
	}
	var index struct{ Manifests []descriptor }
	data, err := os.ReadFile(filepath.Join(layout, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &index); err != nil || len(index.Manifests) != 1 || index.Manifests[0].Annotations["io.containerd.image.name"] != imageVolumeLinuxImage {
		t.Fatalf("index %s (%v)", data, err)
	}
	var manifest struct {
		Config descriptor
		Layers []descriptor
	}
	blob(index.Manifests[0], &manifest)
	var config struct {
		OS, Architecture string
		RootFS           struct {
			DiffIDs []string `json:"diff_ids"`
		}
	}
	blob(manifest.Config, &config)
	if config.OS != "linux" || config.Architecture != "amd64" || len(manifest.Layers) != 1 || len(config.RootFS.DiffIDs) != 1 || config.RootFS.DiffIDs[0] != manifest.Layers[0].Digest {
		t.Fatalf("config %+v layers %+v", config, manifest.Layers)
	}
	layer := filepath.Join(t.TempDir(), "layer.tar")
	if err := os.WriteFile(layer, blob(manifest.Layers[0], nil), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("tar", "-tvf", layer).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	listing := string(out)
	for _, want := range []string{" 1048576 ", "data/large.bin", "data/append.bin", "data/hello.txt", "0/0"} {
		if !strings.Contains(listing, want) {
			t.Fatalf("layer lacks %q:\n%s", want, listing)
		}
	}
}

func TestTimingsMustBeMeasured(t *testing.T) {
	if v, err := requireMicroseconds(map[string]string{"IV_US": "812345"}, "IV_US"); err != nil || v != 812345 {
		t.Fatal(v, err)
	}
	for _, value := range []string{"0", "", "1.5", "-3"} {
		if _, err := requireMicroseconds(map[string]string{"IV_US": value}, "IV_US"); err == nil {
			t.Fatalf("accepted %q", value)
		}
	}
}

func TestImageVolumeLinuxOpsClock(t *testing.T) {
	out, err := exec.Command("bash", "-c", `t=${EPOCHREALTIME/./}; case $t in ''|*[!0-9]*) exit 1;; esac; echo $t`).Output()
	if err != nil || len(strings.TrimSpace(string(out))) < 16 {
		t.Fatalf("%q %v", out, err)
	}
	for _, script := range []string{imageVolumeLinuxOps, imageVolumeLinuxSample, imageVolumeLinuxSync, imageVolumeLinuxSpace, imageVolumeTraceStart, imageVolumeTraceStop} {
		if out, err := exec.Command("bash", "-n", "-c", script).CombinedOutput(); err != nil {
			t.Fatalf("%s %v\n%s", out, err, script)
		}
	}
}

func TestImageVolumeLinuxSpaceScript(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "large.bin"), make([]byte, 8192), 0644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("bash", "-c", imageVolumeLinuxSpace, "iv", dir, "ext4").CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	m, err := parseImageVolumeMeasurements(string(out))
	if err != nil || len(m) != 1 || m["IV_DU_BYTES"] == "" {
		t.Fatalf("%v %v", m, err)
	}
}

func TestLinuxStateBackend(t *testing.T) {
	env := func(fs, snapshotter string) func(string) string {
		return func(k string) string {
			switch k {
			case "LABCONTAINERS_K0S_STATE_FS":
				return fs
			case "LABCONTAINERS_K0S_SNAPSHOTTER":
				return snapshotter
			}
			return ""
		}
	}
	for _, tc := range []struct {
		fs, snapshotter, want string
		dropIn            bool
	}{
		{"", "", "ext4/overlayfs", false},
		{"xfs", "", "xfs/overlayfs", false},
		{"btrfs", "overlayfs", "btrfs/overlayfs", false},
		{"btrfs", "btrfs", "btrfs/btrfs", true},
	} {
		b, err := readLinuxStateBackend(env(tc.fs, tc.snapshotter))
		if err != nil || b.String() != tc.want || (b.containerdDropIn() != nil) != tc.dropIn {
			t.Fatalf("%+v: %v %v", tc, b, err)
		}
	}
	b, _ := readLinuxStateBackend(env("btrfs", "btrfs"))
	if want := "version = 3\n\n[plugins.'io.containerd.cri.v1.images']\n  snapshotter = 'btrfs'\n"; string(b.containerdDropIn()) != want {
		t.Fatalf("%q", b.containerdDropIn())
	}
	for _, bad := range [][2]string{{"zfs", ""}, {"ext4", "btrfs"}, {"xfs", "btrfs"}, {"btrfs", "native"}} {
		if _, err := readLinuxStateBackend(env(bad[0], bad[1])); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestImageVolumeCases(t *testing.T) {
	get := func(v string) func(string) string { return func(string) string { return v } }
	all := []string{"linux", "windows-image-volume", "vhdx", "refs", "hostprocess", "reconfigure"}
	want := func(c map[string]bool, on ...string) {
		t.Helper()
		set := map[string]bool{}
		for _, o := range on {
			set[o] = true
		}
		for _, k := range all {
			if c[k] != set[k] {
				t.Fatalf("%s=%v in %v, want %v", k, c[k], c, on)
			}
		}
	}
	c, err := readImageVolumeCases(get("linux,windows"), "windows")
	if err != nil {
		t.Fatal(err)
	}
	want(c, "linux", "windows-image-volume", "vhdx", "refs")
	if c, err = readImageVolumeCases(get("windows"), "cimfs"); err != nil {
		t.Fatal(err)
	}
	want(c, "windows-image-volume", "vhdx", "refs", "hostprocess", "reconfigure")
	if c, err = readImageVolumeCases(get("hostprocess,reconfigure,vhdx,refs"), "cimfs"); err != nil {
		t.Fatal(err)
	}
	want(c, "vhdx", "refs", "hostprocess", "reconfigure")
	if c, err = readImageVolumeCases(get("linux"), "windows"); err != nil {
		t.Fatal(err)
	}
	want(c, "linux")
	for _, bad := range []string{"", "mac", "linux,", "hostprocess", "reconfigure"} {
		if _, err := readImageVolumeCases(get(bad), "windows"); err == nil {
			t.Fatalf("accepted %q on the windows snapshotter", bad)
		}
	}
}

func TestImageVolumeWindowsScriptsParse(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	scripts := map[string]string{
		"ops": imageVolumeWindowsOps, "sample": imageVolumeWindowsSample, "sync": imageVolumeWindowsSync,
		"image": imageVolumeWindowsImageScript([]string{`C:\LabQualification\k0s.exe`, "ctr"}, "cimfs"),
		"vhdx-setup": fmt.Sprintf(imageVolumeVHDXSetup, imageVolumeLargeMiB), "vhdx-attach": imageVolumeVHDXAttach,
		"vhdx-detach": imageVolumeVHDXDetach, "vhdx-cleanup": imageVolumeVHDXCleanup,
		"refs-setup": fmt.Sprintf(imageVolumeRefsSetup, imageVolumeLargeMiB), "refs-attach": imageVolumeRefsAttach,
		"refs-detach": imageVolumeRefsDetach, "refs-isolation": imageVolumeRefsIsolation, "refs-cleanup": imageVolumeRefsCleanup,
		"on-node-write": imageVolumeOnNode("write", "1073741824"), "on-node-block": imageVolumeOnNodeBlock(`C:\scratch\data\large.bin`),
	}
	for name, script := range scripts {
		path := filepath.Join(t.TempDir(), name+".ps1")
		if err := os.WriteFile(path, []byte(script), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command",
			`$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile('`+path+`',[ref]$null,[ref]$e); $e | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }`).CombinedOutput()
		if err != nil || len(strings.TrimSpace(string(out))) != 0 {
			t.Fatalf("%s: %s %v", name, out, err)
		}
	}
}

func TestImageVolumeRefsCloneCompiles(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command",
		imageVolumeRefsClone+`; [RefsClone].GetMethod('Tree').Name`).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "Tree" {
		t.Fatalf("%s %v", out, err)
	}
}

func TestWindowsSnapshotterBackend(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "LABCONTAINERS_WINDOWS_SNAPSHOTTER" {
				return v
			}
			return ""
		}
	}
	config := []byte("version = 3\n\n[plugins.'io.containerd.cri.v1.images'.pinned_images]\n  sandbox = 'p'\n\n[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]\n  platform = 'windows/amd64'\n  snapshotter = 'windows'\n  differ = 'windows'\n")
	s, err := readWindowsSnapshotter(env(""))
	if err != nil || s != "windows" || string(s.runtimeConfig(config)) != string(config) {
		t.Fatalf("default: %q %v", s, err)
	}
	s, err = readWindowsSnapshotter(env("cimfs"))
	if err != nil || s != "cimfs" {
		t.Fatalf("cimfs: %q %v", s, err)
	}
	want := "version = 3\n\n[plugins.'io.containerd.cri.v1.images'.pinned_images]\n  sandbox = 'p'\n\n[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]\n  platform = 'windows/amd64'\n  snapshotter = 'cimfs'\n  differ = 'cimfs'\n\n[plugins.'io.containerd.cri.v1.images']\n  snapshotter = 'cimfs'\n\n[plugins.'io.containerd.service.v1.diff-service']\n  default = ['windows', 'windows-lcow', 'cimfs']\n"
	if got := string(s.runtimeConfig(config)); got != want {
		t.Fatalf("config\n%s\nwant\n%s", got, want)
	}
	if _, err := readWindowsSnapshotter(env("blockcim")); err == nil {
		t.Fatal("blockcim accepted")
	}
	for _, out := range []string{"mount -t windows-layer C:\\s\\1 -o rw", "mount -t CimFS C:\\s\\2 -o rw,layerCimPath=x"} {
		if m := windowsSnapshotSource.FindStringSubmatch(out); m == nil || !strings.HasPrefix(m[1], `C:\s\`) {
			t.Fatalf("no source in %q", out)
		}
	}
}

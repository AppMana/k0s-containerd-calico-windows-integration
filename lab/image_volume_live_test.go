package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	labv1 "github.com/appmana/labcontainers/api/v1"
	"github.com/appmana/labcontainers/pkg/client"
	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
	native "github.com/k0sproject/k0s/pkg/apis/k0s/v1beta1"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// TestLiveImageVolumeWritable qualifies ImageVolumeWritable on the mixed-OS
// cluster: the k0s candidate's kubelet with the gate on, its embedded Linux
// containerd, and the Windows containerd candidate on the windows snapshotter.
func TestLiveImageVolumeWritable(t *testing.T) {
	if os.Getenv("LABCONTAINERS_IMAGE_VOLUME_WRITABLE") != "1" {
		t.Skip("set LABCONTAINERS_IMAGE_VOLUME_WRITABLE=1 with the mixed-OS qualification inputs and a k0s candidate")
	}
	qualifyK0sWindowsNetworkModeWith(t, false, false, false, true)
}

const (
	imageVolumeLinuxImage = "lab.local/image-volume:large"
	imageVolumeLargeMiB   = 1024
)

// imageVolumeLinuxImageScript writes an uncompressed single-layer OCI archive
// to DIR/image.tar. The layer holds two random SIZE_MIB files, one to be
// written in place and one to be chmodded, and a small text file.
const imageVolumeLinuxImageScript = `
dir=$1 mib=$2 name=$3
rm -rf "$dir"
mkdir -p "$dir/rootfs/data" "$dir/oci/blobs/sha256"
head -c $((mib * 1048576)) /dev/urandom > "$dir/rootfs/data/large.bin"
head -c $((mib * 1048576)) /dev/urandom > "$dir/rootfs/data/meta.bin"
printf 'image content\n' > "$dir/rootfs/data/hello.txt"
tar --numeric-owner --owner=0 --group=0 -C "$dir/rootfs" -cf "$dir/blob" data
rm -rf "$dir/rootfs"
blob() {
  digest=$(sha256sum "$dir/blob" | cut -d' ' -f1)
  size=$(stat -c %s "$dir/blob")
  mv "$dir/blob" "$dir/oci/blobs/sha256/$digest"
}
blob; layer=$digest layer_size=$size
printf '{"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:%s"]}}' "$layer" > "$dir/blob"
blob; config=$digest config_size=$size
printf '{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:%s","size":%s},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:%s","size":%s}]}' "$config" "$config_size" "$layer" "$layer_size" > "$dir/blob"
blob
printf '{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:%s","size":%s,"platform":{"architecture":"amd64","os":"linux"},"annotations":{"io.containerd.image.name":"%s"}}]}' "$digest" "$size" "$name" > "$dir/oci/index.json"
printf '{"imageLayoutVersion":"1.0.0"}' > "$dir/oci/oci-layout"
tar -C "$dir/oci" -cf "$dir/image.tar" oci-layout index.json blobs
rm -rf "$dir/oci"
`

func enableImageVolumeWritable(config *native.ClusterConfig) {
	config.Spec.FeatureGates = append(config.Spec.FeatureGates, native.FeatureGate{Name: "ImageVolumeWritable", Enabled: true, Components: []string{"kubelet"}})
}

// imageVolumeDeployment runs a writer and a peer container that share the
// writable image volume "scratch". The writer also mounts the same image
// read-only as "pristine". Recreate makes the next pod a replacement, not a
// concurrent sibling.
func imageVolumeDeployment(osName, image, volumeImage string) *appsv1.Deployment {
	name := "iv-" + osName
	replicas, grace := int32(1), int64(1)
	scratch, pristine := "/scratch", "/pristine"
	command := []string{"sh", "-c", "exec sleep infinity"}
	if osName == "windows" {
		scratch, pristine = `C:\scratch`, `C:\pristine`
		command = []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "while($true){Start-Sleep -Seconds 3600}"}
	}
	volume := func(name string) v1.Volume {
		return v1.Volume{Name: name, VolumeSource: v1.VolumeSource{Image: &v1.ImageVolumeSource{Reference: volumeImage, PullPolicy: v1.PullNever}}}
	}
	container := func(name string, mounts ...v1.VolumeMount) v1.Container {
		return v1.Container{Name: name, Image: image, ImagePullPolicy: v1.PullNever, Command: command, VolumeMounts: mounts}
	}
	labels := map[string]string{"app": name}
	return &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Strategy: appsv1.DeploymentStrategy{Type: appsv1.RecreateDeploymentStrategyType},
			Template: v1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: labels},
				Spec: v1.PodSpec{
					NodeSelector:                  map[string]string{"kubernetes.io/os": osName},
					TerminationGracePeriodSeconds: &grace,
					Volumes:                       []v1.Volume{volume("scratch"), volume("pristine")},
					Containers: []v1.Container{
						container("writer", v1.VolumeMount{Name: "scratch", MountPath: scratch}, v1.VolumeMount{Name: "pristine", MountPath: pristine, ReadOnly: true}),
						container("peer", v1.VolumeMount{Name: "scratch", MountPath: scratch}),
					},
				},
			},
		},
	}
}

var imageVolumeMeasurement = regexp.MustCompile(`^(IV_[A-Z0-9_]+)=(.*)$`)

func parseImageVolumeMeasurements(out string) (map[string]string, error) {
	values := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		m := imageVolumeMeasurement.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		if _, ok := values[m[1]]; ok {
			return nil, fmt.Errorf("measurement %s repeated", m[1])
		}
		values[m[1]] = m[2]
	}
	if len(values) == 0 {
		return nil, fmt.Errorf("no IV_ measurements in %q", out)
	}
	return values, nil
}

// The writer measures in-place writes through the writable volume. The first
// write to an image file copies it up; the second write to the same file is the
// steady-state cost. chmod on the other large file is the metadata-only change
// that metacopy=on would serve without copying data.
const imageVolumeLinuxWriter = `
set -eu
original=$(head -c 2 /pristine/data/large.bin | od -An -tx1 | tr -d ' \n')
test "$(head -c 2 /scratch/data/large.bin | od -An -tx1 | tr -d ' \n')" = "$original"
now() { t=${EPOCHREALTIME/./}; case $t in ''|*[!0-9]*) echo "no microsecond clock: $t" >&2; exit 1;; esac; echo "$t"; }
t0=$(now); printf X | dd of=/scratch/data/large.bin bs=1 count=1 conv=notrunc 2>/dev/null; t1=$(now)
printf Y | dd of=/scratch/data/large.bin bs=1 seek=1 count=1 conv=notrunc 2>/dev/null; t2=$(now)
chmod 0600 /scratch/data/meta.bin; t3=$(now)
printf 'modified\n' > /scratch/data/hello.txt
printf 'new\n' > /scratch/new.txt
if touch /pristine/denied 2>/dev/null; then echo 'pristine volume is writable' >&2; exit 1; fi
test "$(cat /pristine/data/hello.txt)" = "image content"
test ! -e /pristine/new.txt
test "$(head -c 2 /pristine/data/large.bin | od -An -tx1 | tr -d ' \n')" = "$original"
echo IV_ORIGINAL=$original
echo IV_FILE_BYTES=$(stat -c %s /scratch/data/large.bin)
echo IV_COPYUP_WRITE_US=$(( t1 - t0 ))
echo IV_REWRITE_US=$(( t2 - t1 ))
echo IV_CHMOD_US=$(( t3 - t2 ))
`

const imageVolumeLinuxPeer = `
set -eu
test "$(head -c 2 /scratch/data/large.bin)" = XY
test "$(cat /scratch/data/hello.txt)" = modified
test "$(cat /scratch/new.txt)" = new
test "$(stat -c %a /scratch/data/meta.bin)" = 600
`

const imageVolumeLinuxFresh = `
set -eu
test "$(head -c 2 /scratch/data/large.bin | od -An -tx1 | tr -d ' \n')" = "$1"
test "$(cat /scratch/data/hello.txt)" = "image content"
test ! -e /scratch/new.txt
test "$(stat -c %a /scratch/data/meta.bin)" != 600
`

// The Windows writer picks the image's largest writable file. Image files
// are owned by TrustedInstaller, so the write opens with backup semantics under
// SeRestorePrivilege, which ContainerAdministrator holds.
const imageVolumeWindowsWriter = `$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class ImageVolumeWrite {
  [StructLayout(LayoutKind.Sequential, Pack = 4)]
  struct Privilege { public int Count; public long Luid; public int Attributes; }
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
  [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool LookupPrivilegeValue(string system, string name, out long luid);
  [DllImport("advapi32.dll", SetLastError = true)]
  static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref Privilege state, int length, IntPtr previous, IntPtr returned);
  [DllImport("kernel32.dll")]
  static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
  public static void Enable(string name) {
    IntPtr token;
    if (!OpenProcessToken(GetCurrentProcess(), 0x28, out token)) throw new Win32Exception();
    var p = new Privilege { Count = 1, Attributes = 2 };
    if (!LookupPrivilegeValue(null, name, out p.Luid)) throw new Win32Exception();
    if (!AdjustTokenPrivileges(token, false, ref p, 0, IntPtr.Zero, IntPtr.Zero) || Marshal.GetLastWin32Error() != 0) throw new Win32Exception();
  }
  public static void WriteByte(string path, long offset, byte value) {
    var handle = CreateFile(path, 0x40000000, 7, IntPtr.Zero, 3, 0x02000000, IntPtr.Zero);
    if (handle.IsInvalid) throw new Win32Exception();
    using (var stream = new FileStream(handle, FileAccess.Write)) {
      stream.Seek(offset, SeekOrigin.Begin);
      stream.WriteByte(value);
    }
  }
}
'@
[ImageVolumeWrite]::Enable('SeRestorePrivilege')
[ImageVolumeWrite]::Enable('SeBackupPrivilege')
"IV_TOP_SCRATCH=$((Get-ChildItem -LiteralPath C:\scratch -Force | ForEach-Object Name) -join ';')"
"IV_TOP_PRISTINE=$((Get-ChildItem -LiteralPath C:\pristine -Force | ForEach-Object Name) -join ';')"
$candidates = @(Get-ChildItem -LiteralPath C:\pristine -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable enumErrors | Where-Object { -not $_.IsReadOnly } | Sort-Object Length -Descending)
"IV_PRISTINE_FILES=$($candidates.Count)"
"IV_ENUM_ERRORS=$($enumErrors.Count)"
$enumErrors | Select-Object -First 5 | ForEach-Object { [Console]::Error.WriteLine($_.ToString()) }
$file = $null
foreach ($c in $candidates) {
  $relative = $c.FullName.Substring('C:\pristine'.Length)
  if (Test-Path -LiteralPath ('C:\scratch' + $relative) -PathType Leaf) { $file = Get-Item -LiteralPath ('C:\scratch' + $relative) -Force; break }
}
if (-not $file) { throw 'no image file is present in both the writable and the read-only volume' }
"IV_LARGEST_PRISTINE=$($candidates[0].FullName) $($candidates[0].Length)"
$read = { param($p) $s=[IO.File]::Open($p,'Open','Read','ReadWrite'); try { $b=New-Object byte[] 2; $null=$s.Read($b,0,2); [BitConverter]::ToString($b) } finally { $s.Dispose() } }
$original = & $read ('C:\pristine' + $relative)
if ((& $read $file.FullName) -ne $original) { throw 'scratch differs from the image before any write' }
$w = [Diagnostics.Stopwatch]::StartNew(); [ImageVolumeWrite]::WriteByte($file.FullName, 0, 0x58); $w.Stop(); $copyup = $w.Elapsed
$w = [Diagnostics.Stopwatch]::StartNew(); [ImageVolumeWrite]::WriteByte($file.FullName, 1, 0x59); $w.Stop(); $rewrite = $w.Elapsed
Set-Content -LiteralPath C:\scratch\new.txt -Value new -NoNewline
$denied = $false; try { Set-Content -LiteralPath C:\pristine\denied.txt -Value x } catch { $denied = $true }
if (-not $denied) { throw 'pristine volume is writable' }
if (Test-Path C:\pristine\new.txt) { throw 'pristine volume sees the scratch write' }
if ((& $read ('C:\pristine' + $relative)) -ne $original) { throw 'pristine volume sees the scratch write' }
"IV_FILE=$relative"
"IV_ORIGINAL=$original"
"IV_FILE_BYTES=$($file.Length)"
"IV_COPYUP_WRITE_US=$([long]($copyup.Ticks / 10))"
"IV_REWRITE_US=$([long]($rewrite.Ticks / 10))"
`

func imageVolumeWindowsPeer(relative string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$s=[IO.File]::Open('C:\scratch%s','Open','Read','ReadWrite'); try { $b=New-Object byte[] 2; $null=$s.Read($b,0,2) } finally { $s.Dispose() }
if ([BitConverter]::ToString($b) -ne '58-59') { throw ('peer reads ' + [BitConverter]::ToString($b)) }
if ((Get-Content -LiteralPath C:\scratch\new.txt -Raw) -ne 'new') { throw 'peer does not see new.txt' }
'IV_PEER=ok'`, relative)
}

func imageVolumeWindowsFresh(relative, original string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$s=[IO.File]::Open('C:\scratch%s','Open','Read','ReadWrite'); try { $b=New-Object byte[] 2; $null=$s.Read($b,0,2) } finally { $s.Dispose() }
if ([BitConverter]::ToString($b) -ne '%s') { throw ('replacement reads ' + [BitConverter]::ToString($b)) }
if (Test-Path C:\scratch\new.txt) { throw 'replacement sees new.txt' }
'IV_FRESH=ok'`, relative, original)
}

type imageVolumeLab struct {
	t              *testing.T
	ctx            context.Context
	linux, windows *client.Node
	exec           func(*client.Node, time.Duration, ...string) *labv1.ExecResponse
	windowsCtr     []string
}

func (l *imageVolumeLab) must(node *client.Node, timeout time.Duration, args ...string) string {
	l.t.Helper()
	r := l.exec(node, timeout, args...)
	if r.ExitCode != 0 {
		l.t.Fatalf("%v: exit %d: %s %s", args, r.ExitCode, r.Stdout, r.Stderr)
	}
	return string(r.Stdout)
}

func (l *imageVolumeLab) kubectl(timeout time.Duration, args ...string) string {
	l.t.Helper()
	return l.must(l.linux, timeout, append([]string{"k0s", "kubectl", "--request-timeout=" + timeout.String()}, args...)...)
}

func (l *imageVolumeLab) inPod(pod, container string, timeout time.Duration, script string, args ...string) string {
	l.t.Helper()
	argv := []string{"exec", pod, "-c", container, "--"}
	if strings.HasPrefix(pod, "iv-windows") {
		argv = append(argv, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	} else {
		argv = append(append(argv, "bash", "-c", script, "iv"), args...)
	}
	return l.kubectl(timeout, argv...)
}

func (l *imageVolumeLab) readyPod(app, not string) string {
	l.t.Helper()
	deadline := time.Now().Add(5 * time.Minute)
	for {
		var pods v1.PodList
		out := l.kubectl(30*time.Second, "get", "pods", "-l", "app="+app, "-o", "json")
		if err := json.Unmarshal([]byte(out), &pods); err != nil {
			l.t.Fatal(err)
		}
		for _, p := range pods.Items {
			if p.Name == not || p.DeletionTimestamp != nil {
				continue
			}
			for _, c := range p.Status.Conditions {
				if c.Type == v1.PodReady && c.Status == v1.ConditionTrue {
					return p.Name
				}
			}
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("no ready %s pod other than %q: %s", app, not, l.kubectl(30*time.Second, "describe", "pods", "-l", "app="+app))
		}
		time.Sleep(3 * time.Second)
	}
}

func (l *imageVolumeLab) kubeletGate(node string) {
	l.t.Helper()
	var configz struct {
		KubeletConfig struct {
			FeatureGates map[string]bool `json:"featureGates"`
		} `json:"kubeletconfig"`
	}
	out := l.kubectl(30*time.Second, "get", "--raw", "/api/v1/nodes/"+node+"/proxy/configz")
	if err := json.Unmarshal([]byte(out), &configz); err != nil {
		l.t.Fatal(err)
	}
	if !configz.KubeletConfig.FeatureGates["ImageVolumeWritable"] {
		l.t.Fatalf("%s kubelet does not run with ImageVolumeWritable: %v", node, configz.KubeletConfig.FeatureGates)
	}
}

// snapshotKeys lists the runtime's writable "scratch" volume snapshots.
func (l *imageVolumeLab) snapshotKeys(node *client.Node, ctr []string, snapshotter string) []string {
	l.t.Helper()
	out := l.must(node, time.Minute, append(append([]string(nil), ctr...), "snapshots", "--snapshotter", snapshotter, "ls")...)
	var keys []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && (strings.HasSuffix(fields[0], "/volume-scratch") || strings.HasSuffix(fields[0], `\volume-scratch`)) {
			keys = append(keys, fields[0])
		}
	}
	return keys
}

func (l *imageVolumeLab) one(keys []string, what string) string {
	l.t.Helper()
	if len(keys) != 1 {
		l.t.Fatalf("expected one %s, found %v", what, keys)
	}
	return keys[0]
}

func (l *imageVolumeLab) eventually(what string, check func() error) {
	l.t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			l.t.Fatalf("%s: %v", what, err)
		}
		time.Sleep(5 * time.Second)
	}
}

func (l *imageVolumeLab) apply(d *appsv1.Deployment) {
	l.t.Helper()
	body, err := json.Marshal(d)
	if err != nil {
		l.t.Fatal(err)
	}
	if out, err := l.linux.Commands().Pipe(l.ctx, bytes.NewReader(body), "k0s", "kubectl", "apply", "-f", "-"); err != nil {
		l.t.Fatalf("apply %s: %s: %v", d.Name, out, err)
	}
}

func (l *imageVolumeLab) measurements(out string) map[string]string {
	l.t.Helper()
	m, err := parseImageVolumeMeasurements(out)
	if err == nil {
		err = requireCopyUpTiming(m)
	}
	if err != nil {
		l.t.Fatal(err)
	}
	return m
}

// A copy-up of a whole image file cannot take no time; zero means the clock
// in the container had no sub-second resolution.
func requireCopyUpTiming(m map[string]string) error {
	for _, key := range []string{"IV_COPYUP_WRITE_US", "IV_REWRITE_US"} {
		if _, err := strconv.ParseInt(m[key], 10, 64); err != nil {
			return fmt.Errorf("%s=%q is not a microsecond count", key, m[key])
		}
	}
	if v, _ := strconv.ParseInt(m["IV_COPYUP_WRITE_US"], 10, 64); v <= 0 {
		return fmt.Errorf("copy-up of %s bytes measured %dus", m["IV_FILE_BYTES"], v)
	}
	return nil
}

func (l *imageVolumeLab) linuxCase() {
	t := l.t
	ctr := []string{"k0s", "ctr", "-n", "k8s.io"}
	const dir = "/var/lib/k0s/image-volume-build"
	t.Log(l.must(l.linux, 10*time.Minute, "sh", "-ec", imageVolumeLinuxImageScript, "build", dir, strconv.Itoa(imageVolumeLargeMiB), imageVolumeLinuxImage))
	images := runtimeimages.Images{Command: ctr, Snapshotter: "overlayfs"}
	importCtx, cancel := context.WithTimeout(l.ctx, 10*time.Minute)
	err := images.Import(importCtx, l.linux.Commands(), []string{dir + "/image.tar"}, false)
	if err == nil {
		err = images.RequireReady(importCtx, l.linux.Commands(), []string{imageVolumeLinuxImage})
	}
	cancel()
	if err != nil {
		t.Fatalf("Linux image volume image: %v", err)
	}
	l.must(l.linux, time.Minute, "rm", "-rf", dir)
	metacopy := strings.TrimSpace(l.must(l.linux, 10*time.Second, "cat", "/sys/module/overlay/parameters/metacopy"))
	kernel := strings.TrimSpace(l.must(l.linux, 10*time.Second, "uname", "-r"))

	l.apply(imageVolumeDeployment("linux", upgradeLinuxImage, imageVolumeLinuxImage))
	pod := l.readyPod("iv-linux", "")
	key := l.one(l.snapshotKeys(l.linux, ctr, "overlayfs"), "Linux scratch snapshot")
	mounts := l.must(l.linux, 10*time.Second, "cat", "/proc/mounts")
	var upper string
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != key {
			continue
		}
		for _, o := range strings.Split(fields[3], ",") {
			if dir, ok := strings.CutPrefix(o, "upperdir="); ok {
				upper = dir
			}
		}
		if !strings.Contains(","+fields[3]+",", ",rw,") {
			t.Fatalf("writable volume mounted %s", fields[3])
		}
	}
	if upper == "" {
		t.Fatalf("no overlay mount at %s", key)
	}

	m := l.measurements(l.inPod(pod, "writer", 5*time.Minute, imageVolumeLinuxWriter))
	l.inPod(pod, "peer", time.Minute, imageVolumeLinuxPeer)
	usage := l.must(l.linux, time.Minute, "sh", "-ec", `du -sb "$1" | cut -f1; stat -c %s "$1/data/large.bin"; du -B1 "$1/data/meta.bin" | cut -f1; df -B1 --output=used /var/lib/k0s | tail -1`, "usage", upper)
	before := strings.Fields(usage)
	if len(before) != 4 {
		t.Fatalf("usage: %q", usage)
	}
	t.Logf("IMAGE_VOLUME_LINUX kernel=%s metacopy=%s file_bytes=%s copyup_write_us=%s rewrite_us=%s chmod_us=%s upper_bytes=%s upper_large_bytes=%s upper_meta_allocated=%s state_used_bytes=%s",
		kernel, metacopy, m["IV_FILE_BYTES"], m["IV_COPYUP_WRITE_US"], m["IV_REWRITE_US"], m["IV_CHMOD_US"], before[0], before[1], before[2], before[3])
	if before[1] != m["IV_FILE_BYTES"] {
		t.Fatalf("copy-up holds %s of %s bytes", before[1], m["IV_FILE_BYTES"])
	}

	l.kubectl(2*time.Minute, "delete", "pod", pod, "--wait=true")
	fresh := l.readyPod("iv-linux", pod)
	l.inPod(fresh, "writer", time.Minute, imageVolumeLinuxFresh, m["IV_ORIGINAL"])
	l.eventually("old Linux scratch snapshot and upper directory reclaimed", func() error {
		keys := l.snapshotKeys(l.linux, ctr, "overlayfs")
		for _, k := range keys {
			if k == key {
				return fmt.Errorf("snapshot %s remains", key)
			}
		}
		if len(keys) != 1 {
			return fmt.Errorf("replacement scratch snapshots %v", keys)
		}
		if r := l.exec(l.linux, 10*time.Second, "test", "!", "-e", upper); r.ExitCode != 0 {
			return fmt.Errorf("%s remains", upper)
		}
		if strings.Contains(l.must(l.linux, 10*time.Second, "cat", "/proc/mounts"), " "+key+" ") {
			return fmt.Errorf("%s still mounted", key)
		}
		return nil
	})
	after := strings.TrimSpace(l.must(l.linux, 10*time.Second, "sh", "-c", "df -B1 --output=used /var/lib/k0s | tail -1"))
	t.Logf("IMAGE_VOLUME_LINUX_RECLAIMED old_key=%s state_used_before=%s state_used_after=%s", key, before[3], after)
	l.kubectl(2*time.Minute, "delete", "deployment", "iv-linux", "--wait=true")
}

var windowsLayerSource = regexp.MustCompile(`-t windows-layer (\S+)`)

func (l *imageVolumeLab) windowsCase() {
	t := l.t
	l.apply(imageVolumeDeployment("windows", networkProbeWindowsImage, networkProbeWindowsImage))
	pod := l.readyPod("iv-windows", "")
	key := l.one(l.snapshotKeys(l.windows, l.windowsCtr, "windows"), "Windows scratch snapshot")
	mountsOut := l.must(l.windows, time.Minute, append(append([]string(nil), l.windowsCtr...), "snapshots", "--snapshotter", "windows", "mounts", `C:\iv`, key)...)
	source := windowsLayerSource.FindStringSubmatch(mountsOut)
	if source == nil {
		t.Fatalf("no windows-layer mount for %s: %s", key, mountsOut)
	}
	snapshotDir := source[1]
	size := func() string {
		return strings.TrimSpace(l.must(l.windows, time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
			fmt.Sprintf(`$ErrorActionPreference='Stop'; (Get-ChildItem -LiteralPath '%s' -Recurse -File -Force | Measure-Object -Property Length -Sum).Sum`, snapshotDir)))
	}
	initial := size()

	m := l.measurements(l.inPod(pod, "writer", 15*time.Minute, imageVolumeWindowsWriter))
	l.inPod(pod, "peer", time.Minute, imageVolumeWindowsPeer(m["IV_FILE"]))
	written := size()
	t.Logf("IMAGE_VOLUME_WINDOWS file=%s file_bytes=%s copyup_write_us=%s rewrite_us=%s snapshot=%s snapshot_bytes_before=%s snapshot_bytes_after=%s",
		m["IV_FILE"], m["IV_FILE_BYTES"], m["IV_COPYUP_WRITE_US"], m["IV_REWRITE_US"], snapshotDir, initial, written)

	l.kubectl(3*time.Minute, "delete", "pod", pod, "--wait=true")
	fresh := l.readyPod("iv-windows", pod)
	l.inPod(fresh, "writer", 2*time.Minute, imageVolumeWindowsFresh(m["IV_FILE"], m["IV_ORIGINAL"]))
	l.eventually("old Windows scratch snapshot reclaimed", func() error {
		keys := l.snapshotKeys(l.windows, l.windowsCtr, "windows")
		for _, k := range keys {
			if k == key {
				return fmt.Errorf("snapshot %s remains", key)
			}
		}
		if len(keys) != 1 {
			return fmt.Errorf("replacement scratch snapshots %v", keys)
		}
		r := l.exec(l.windows, 30*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", fmt.Sprintf(`if (Test-Path -LiteralPath '%s') { exit 1 }`, snapshotDir))
		if r.ExitCode != 0 {
			return fmt.Errorf("%s remains", snapshotDir)
		}
		return nil
	})
	t.Logf("IMAGE_VOLUME_WINDOWS_RECLAIMED old_key=%s snapshot=%s", key, snapshotDir)
	l.kubectl(3*time.Minute, "delete", "deployment", "iv-windows", "--wait=true")
}

func (l *imageVolumeLab) qualify() {
	l.kubeletGate("linux")
	l.kubeletGate("windows")
	l.linuxCase()
	l.windowsCase()
	l.t.Log("IMAGE_VOLUME_WRITABLE_COMPLETE")
}

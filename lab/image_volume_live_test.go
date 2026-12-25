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
// containerd on the selected state filesystem and snapshotter, and, when
// selected, the Windows containerd candidate on the windows snapshotter.
func TestLiveImageVolumeWritable(t *testing.T) {
	if os.Getenv("LABCONTAINERS_IMAGE_VOLUME_WRITABLE") != "1" {
		t.Skip("set LABCONTAINERS_IMAGE_VOLUME_WRITABLE=1 with the mixed-OS qualification inputs and a k0s candidate")
	}
	snap, err := readWindowsSnapshotter(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readImageVolumeCases(os.Getenv, snap); err != nil {
		t.Fatal(err)
	}
	qualifyK0sWindowsNetworkModeWith(t, false, false, "", true)
}

// readImageVolumeCases selects the qualification's cases. windows stands for
// every Windows case the snapshotter supports; hostprocess and reconfigure
// need vhdx.
func readImageVolumeCases(getenv func(string) string, snapshotter windowsSnapshotter) (map[string]bool, error) {
	cases := map[string]bool{}
	for _, c := range strings.Split(getenv("LABCONTAINERS_IMAGE_VOLUME_CASES"), ",") {
		switch c {
		case "linux", "product", "delta", "clone", "windows-image-volume", "vhdx", "refs":
			cases[c] = true
		case "hostprocess", "reconfigure":
			if snapshotter != "vhdx" {
				return nil, fmt.Errorf("the %s case needs LABCONTAINERS_WINDOWS_SNAPSHOTTER=vhdx", c)
			}
			cases[c] = true
		case "windows":
			for _, w := range []string{"windows-image-volume", "vhdx", "refs"} {
				cases[w] = true
			}
			if snapshotter == "vhdx" {
				cases["hostprocess"], cases["reconfigure"] = true, true
			}
		default:
			return nil, fmt.Errorf("LABCONTAINERS_IMAGE_VOLUME_CASES lists linux, product, delta, clone, windows,windows-image-volume, vhdx, refs, hostprocess and/or reconfigure, not %q", c)
		}
	}
	return cases, nil
}

const (
	imageVolumeLinuxImage   = "lab.local/image-volume:large"
	imageVolumeWindowsImage = "lab.local/image-volume-windows:large"
	imageVolumeLargeMiB     = 2048
	// The partial write lands 1 GiB into the 2 GiB file.
	imageVolumeWriteBlock = 262144
)

// imageVolumeLinuxImageScript writes an uncompressed single-layer OCI archive
// to DIR/image.tar. The layer holds two random SIZE_MIB files, one written in
// place and one appended to, and a small text file.
const imageVolumeLinuxImageScript = `
dir=$1 mib=$2 name=$3
rm -rf "$dir"
mkdir -p "$dir/rootfs/data" "$dir/oci/blobs/sha256"
head -c $((mib * 1048576)) /dev/urandom > "$dir/rootfs/data/large.bin"
head -c $((mib * 1048576)) /dev/urandom > "$dir/rootfs/data/append.bin"
printf 'image content\n' > "$dir/rootfs/data/hello.txt"
printf 'settings v1\n' > "$dir/rootfs/data/settings.asset"
printf 'obsolete\n' > "$dir/rootfs/data/obsolete.txt"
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

// requireMicroseconds rejects a timing that is not a positive microsecond
// count: zero means the clock had no sub-second resolution.
func requireMicroseconds(m map[string]string, key string) (int64, error) {
	v, err := strconv.ParseInt(m[key], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s=%q is not a microsecond count", key, m[key])
	}
	if v <= 0 {
		return 0, fmt.Errorf("%s measured %dus", key, v)
	}
	return v, nil
}

// The container side of each Linux operation. Writes are 4 KiB of random data;
// each prints its duration and the SHA-256 of the block it wrote.
const imageVolumeLinuxOps = `
set -eu
now() { t=${EPOCHREALTIME/./}; case $t in ''|*[!0-9]*) echo "no microsecond clock: $t" >&2; exit 1;; esac; echo "$t"; }
block() { dd if="$1" bs=4096 skip="$2" count=1 2>/dev/null | sha256sum | cut -d' ' -f1; }
size() { stat -c %s "$1"; }
op=$1; shift
case $op in
original)
  test "$(block /scratch/data/large.bin ` + "262144" + `)" = "$(block /pristine/data/large.bin 262144)"
  echo IV_ORIGINAL=$(block /pristine/data/large.bin 262144)
  echo IV_APPEND_BYTES=$(size /pristine/data/append.bin);;
write)
  head -c 4096 /dev/urandom > /tmp/block
  t0=$(now); dd if=/tmp/block of=/scratch/data/large.bin bs=4096 seek="$1" count=1 conv=notrunc 2>/dev/null; t1=$(now)
  echo IV_US=$((t1 - t0)); echo IV_BLOCK=$(sha256sum /tmp/block | cut -d' ' -f1);;
append)
  head -c 4096 /dev/urandom > /tmp/block
  t0=$(now); cat /tmp/block >> /scratch/data/append.bin; t1=$(now)
  echo IV_US=$((t1 - t0)); echo IV_BLOCK=$(sha256sum /tmp/block | cut -d' ' -f1);;
semantics)
  t0=$(now)
  mkdir /scratch/data/Resources
  printf '{}\n' > /scratch/data/Resources/PerformanceTestRunInfo.json
  printf 'replaced\n' > /tmp/UnityTempFile
  python3 -c 'import errno, os, sys
try:
    os.rename("/tmp/UnityTempFile", "/scratch/data/hello.txt")
except OSError as e:
    sys.exit(0 if e.errno == errno.EXDEV else "rename: %s" % e)
sys.exit("rename across filesystems succeeded")'
  mv -f /tmp/UnityTempFile /scratch/data/hello.txt
  printf 'settings v2\n' > /scratch/data/.settings.asset.tmp
  python3 -c 'import os; os.replace("/scratch/data/.settings.asset.tmp", "/scratch/data/settings.asset")'
  printf 'guid: 0\n' > /scratch/data/settings.asset.meta
  printf 'x' > /scratch/data/__Preservation; printf 'x' > /scratch/data/__Preservation.meta
  rm /scratch/data/__Preservation /scratch/data/__Preservation.meta
  rm /scratch/data/obsolete.txt
  t1=$(now)
  mkdir -p /scratch/Library/Artifacts
  for i in $(seq 1 1000); do printf 'a%s' "$i" > /scratch/Library/Artifacts/$i; done
  for i in $(seq 1 1000); do printf 'b%s' "$i" > /scratch/Library/Artifacts/$i.tmp; mv -f /scratch/Library/Artifacts/$i.tmp /scratch/Library/Artifacts/$i; done
  for i in $(seq 1 2 1000); do rm /scratch/Library/Artifacts/$i; done
  t2=$(now)
  echo IV_SEMANTICS_US=$((t1 - t0)); echo IV_CHURN_US=$((t2 - t1));;
writer)
  if touch /pristine/denied 2>/dev/null; then echo 'pristine volume is writable' >&2; exit 1; fi
  test "$(block /pristine/data/large.bin 262144)" = "$1"
  test "$(size /pristine/data/append.bin)" = "$2"
  printf 'new\n' > /scratch/new.txt
  test ! -e /pristine/new.txt
  test "$(cat /pristine/data/hello.txt)" = "image content"
  test "$(cat /pristine/data/settings.asset)" = "settings v1"
  test -e /pristine/data/obsolete.txt
  test ! -e /pristine/data/Resources
  test ! -e /pristine/data/settings.asset.meta
  test ! -e /pristine/Library
  echo IV_WRITER=ok;;
peer)
  test "$(block /scratch/data/large.bin 262144)" = "$1"
  test "$(size /scratch/data/append.bin)" = "$2"
  test "$(cat /scratch/new.txt)" = new
  test "$(cat /scratch/data/Resources/PerformanceTestRunInfo.json)" = '{}'
  test "$(cat /scratch/data/hello.txt)" = replaced
  test "$(cat /scratch/data/settings.asset)" = "settings v2"
  test -e /scratch/data/settings.asset.meta
  test ! -e /scratch/data/__Preservation && test ! -e /scratch/data/__Preservation.meta
  test ! -e /scratch/data/obsolete.txt
  test "$(ls /scratch/Library/Artifacts | wc -l)" = 500
  test "$(cat /scratch/Library/Artifacts/1000)" = b1000
  echo IV_PEER=ok;;
fresh)
  test "$(block /scratch/data/large.bin 262144)" = "$1"
  test "$(size /scratch/data/append.bin)" = "$2"
  test ! -e /scratch/new.txt
  test "$(cat /scratch/data/hello.txt)" = "image content"
  test "$(cat /scratch/data/settings.asset)" = "settings v1"
  test -e /scratch/data/obsolete.txt
  test ! -e /scratch/data/Resources
  test ! -e /scratch/data/settings.asset.meta
  test ! -e /scratch/Library
  echo IV_FRESH=ok;;
esac
`

// Node side: cumulative sectors written to the state disk and bytes used on it.
const imageVolumeLinuxSample = `
set -eu
dev=$(basename "$(readlink -f /dev/disk/by-id/virtio-lc-k0s-state)")
set -- $(cat "/sys/block/$dev/stat")
echo "IV_SECTORS=$7"
echo "IV_USED=$(df -B1 --output=used /var/lib/k0s | tail -1 | tr -d ' ')"
`

const imageVolumeLinuxSync = `
set -eu
t0=$(date +%s%N); sync -f /var/lib/k0s; t1=$(date +%s%N)
echo "IV_SYNC_US=$(( (t1 - t0) / 1000 ))"
`

// Function tracing of the copy-up path for the duration of one operation.
// Each name is filtered on its own: a kernel without the symbol skips it.
const imageVolumeTraceStart = `
set -eu
cd /sys/kernel/tracing
echo 0 > tracing_on
echo > trace
echo nop > current_tracer
echo > set_ftrace_filter
for f in vfs_clone_file_range do_clone_file_range vfs_copy_file_range do_splice_direct xfs_file_remap_range btrfs_remap_file_range ovl_copy_up_flags ovl_copy_up_with_data ovl_copy_up_file ovl_copy_up_data; do
  echo "$f" >> set_ftrace_filter 2>/dev/null || true
done
echo "IV_TRACED=$(tr '\n' ' ' < set_ftrace_filter)"
for f in vfs_clone_file_range do_clone_file_range vfs_copy_file_range btrfs_remap_file_range xfs_file_remap_range; do
  echo "r:iv_ret_$f $f ret=\$retval" >> kprobe_events 2>/dev/null && echo 1 > "events/kprobes/iv_ret_$f/enable" || true
done
echo function > current_tracer
echo 1 > tracing_on
`

const imageVolumeTraceStop = `
set -eu
cd /sys/kernel/tracing
echo 0 > tracing_on
for f in vfs_clone_file_range do_clone_file_range vfs_copy_file_range do_splice_direct xfs_file_remap_range btrfs_remap_file_range ovl_copy_up_flags ovl_copy_up_with_data ovl_copy_up_file ovl_copy_up_data; do
  echo "IV_CALLS_$(echo "$f" | tr a-z A-Z)=$(grep -E '^ +(dd|cat)-[0-9]+ ' trace | grep -c " $f <-" || true)"
done
for f in vfs_clone_file_range do_clone_file_range vfs_copy_file_range btrfs_remap_file_range xfs_file_remap_range; do
  test -d "events/kprobes/iv_ret_$f" || continue
  echo "IV_RETLINES_$(echo "$f" | tr a-z A-Z)=$(grep -c " iv_ret_$f:" trace || true):$(cat "events/kprobes/iv_ret_$f/enable"):$(grep -m1 " iv_ret_$f:" trace | tr -s ' ' | tr ' =' '__')"
  echo "IV_RET_$(echo "$f" | tr a-z A-Z)=$(grep -E '^ +(dd|cat)-[0-9]+ ' trace | grep " iv_ret_$f:" | sed -n 's/.* ret=\([^ ]*\).*/\1/p' | sort | uniq -c | awk '{printf "%s%sx%s", (NR>1?",":""), $1, $2}')"
  echo 0 > "events/kprobes/iv_ret_$f/enable"
  echo "-:iv_ret_$f" >> kprobe_events
done
echo nop > current_tracer
echo > set_ftrace_filter
echo > trace
`

// Space the writable volume's own data holds: overlay upper directories and
// btrfs subvolumes. On btrfs, exclusive bytes are what is not shared with the
// image; on XFS, shared extents of the written file are reflinked from it.
const imageVolumeLinuxSpace = `
set -eu
path=$1 fs=$2
echo "IV_DU_BYTES=$(du -sb "$path" | cut -f1)"
case $fs in
btrfs)
  echo "IV_NOCOW_DIRS=$(lsattr -d "$path" /var/lib/k0s/containerd/io.containerd.snapshotter.v1.*/snapshots 2>/dev/null | awk '$1 ~ /C/ {printf "%s;", $2}')"
  set -- $(btrfs filesystem du -s --raw "$path" | tail -1)
  echo "IV_BTRFS_TOTAL=$1"; echo "IV_BTRFS_EXCLUSIVE=$2"; echo "IV_BTRFS_SHARED=$3";;
xfs)
  for f in large append; do
    test -e "$path/data/$f.bin" || continue
    echo "IV_XFS_$(echo $f | tr a-z A-Z)_EXTENTS=$(filefrag -v "$path/data/$f.bin" | grep -cE '^ +[0-9]+:')"
    echo "IV_XFS_$(echo $f | tr a-z A-Z)_SHARED=$(filefrag -v "$path/data/$f.bin" | grep -cE '^ +[0-9]+:.*shared')"
  done;;
esac
`

// The windows-layer view of an image volume is the image's Files tree.
const imageVolumeWindowsOps = `$ErrorActionPreference='Stop'
function Block($p, $o) { $s=[IO.File]::Open($p,'Open','Read','ReadWrite'); try { $b=New-Object byte[] 4096; $null=$s.Seek($o,'Begin'); $n=0; while($n -lt 4096){ $r=$s.Read($b,$n,4096-$n); if($r -le 0){throw 'short read'}; $n+=$r }; [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower() } finally { $s.Dispose() } }
function Write4k($p, $o, [switch]$Append) { $b=New-Object byte[] 4096; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); $w=[Diagnostics.Stopwatch]::StartNew(); $s=[IO.File]::Open($p,'Open','ReadWrite','ReadWrite'); try { if($Append){$null=$s.Seek(0,'End')} else {$null=$s.Seek($o,'Begin')}; $s.Write($b,0,4096) } finally { $s.Dispose() }; $w.Stop(); "IV_US=$([long]($w.Elapsed.Ticks/10))"; "IV_BLOCK=$([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower())" }
$offset = [long]1073741824
$op, $a1, $a2 = $args
switch ($op) {
 'original' { "IV_TOP_SCRATCH=$((Get-ChildItem -LiteralPath C:\scratch -Force | ForEach-Object Name) -join ';')"; "IV_TOP_PRISTINE=$((Get-ChildItem -LiteralPath C:\pristine -Force | ForEach-Object Name) -join ';')"; "IV_DATA_SCRATCH=$((Get-ChildItem -LiteralPath C:\scratch\data -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')"; "IV_DATA_PRISTINE=$((Get-ChildItem -LiteralPath C:\pristine\data -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')"; if((Block C:\scratch\data\large.bin $offset) -ne (Block C:\pristine\data\large.bin $offset)){throw 'scratch differs from the image'}; "IV_ORIGINAL=$(Block C:\pristine\data\large.bin $offset)"; "IV_APPEND_BYTES=$((Get-Item C:\pristine\data\append.bin).Length)" }
 'write' { Write4k C:\scratch\data\large.bin ([long]$a1) }
 'append' { Write4k C:\scratch\data\append.bin 0 -Append }
 'semantics' {
   $w=[Diagnostics.Stopwatch]::StartNew()
   New-Item -ItemType Directory C:\scratch\data\Resources | Out-Null
   [IO.File]::WriteAllText('C:\scratch\data\Resources\PerformanceTestRunInfo.json','{}')
   $tmp=Join-Path $env:TEMP UnityTempFile; [IO.File]::WriteAllText($tmp,'replaced')
   try { [IO.File]::Replace($tmp,'C:\scratch\data\hello.txt',$null); "IV_CROSS_VOLUME_REPLACE=ok" } catch { "IV_CROSS_VOLUME_REPLACE=$($_.Exception.GetType().Name)"; Move-Item -LiteralPath $tmp -Destination C:\scratch\data\hello.txt -Force }
   [IO.File]::WriteAllText('C:\scratch\data\.settings.asset.tmp','settings v2')
   [IO.File]::Replace('C:\scratch\data\.settings.asset.tmp','C:\scratch\data\settings.asset',$null)
   [IO.File]::WriteAllText('C:\scratch\data\settings.asset.meta','guid: 0')
   [IO.File]::WriteAllText('C:\scratch\data\__Preservation','x'); [IO.File]::WriteAllText('C:\scratch\data\__Preservation.meta','x')
   Remove-Item C:\scratch\data\__Preservation,C:\scratch\data\__Preservation.meta
   Remove-Item C:\scratch\data\obsolete.txt
   $w.Stop(); "IV_SEMANTICS_US=$([long]($w.Elapsed.Ticks/10))"
   $w=[Diagnostics.Stopwatch]::StartNew()
   $a='C:\scratch\Library\Artifacts'; New-Item -ItemType Directory $a | Out-Null
   for($i=1;$i -le 1000;$i++){ [IO.File]::WriteAllText("$a\$i","a$i") }
   for($i=1;$i -le 1000;$i++){ [IO.File]::WriteAllText("$a\$i.tmp","b$i"); [IO.File]::Replace("$a\$i.tmp","$a\$i",$null) }
   for($i=1;$i -le 1000;$i+=2){ [IO.File]::Delete("$a\$i") }
   $w.Stop(); "IV_CHURN_US=$([long]($w.Elapsed.Ticks/10))"
 }
 'writer' { $denied=$false; try { Set-Content -LiteralPath C:\pristine\denied.txt -Value x } catch { $denied=$true }; if(-not $denied){throw 'pristine volume is writable'}; if((Block C:\pristine\data\large.bin $offset) -ne $a1){throw 'pristine sees the write'}; if((Get-Item C:\pristine\data\append.bin).Length -ne [long]$a2){throw 'pristine sees the append'}; Set-Content -LiteralPath C:\scratch\new.txt -Value new -NoNewline; if(Test-Path C:\pristine\new.txt){throw 'pristine sees new.txt'}; if((Get-Content -Raw C:\pristine\data\hello.txt) -ne "image content$([char]10)"){throw 'pristine hello changed'}; if((Get-Content -Raw C:\pristine\data\settings.asset) -ne "settings v1$([char]10)"){throw 'pristine settings changed'}; if(-not (Test-Path C:\pristine\data\obsolete.txt)){throw 'pristine lost obsolete.txt'}; if(Test-Path C:\pristine\data\Resources){throw 'pristine sees Resources'}; if(Test-Path C:\pristine\Library){throw 'pristine sees Library'}; 'IV_WRITER=ok' }
 'peer' { if((Block C:\scratch\data\large.bin $offset) -ne $a1){throw 'peer does not see the write'}; if((Get-Item C:\scratch\data\append.bin).Length -ne [long]$a2){throw 'peer does not see the append'}; if((Get-Content -LiteralPath C:\scratch\new.txt -Raw) -ne 'new'){throw 'peer does not see new.txt'}; if((Get-Content -Raw C:\scratch\data\Resources\PerformanceTestRunInfo.json) -ne '{}'){throw 'peer: Resources'}; if((Get-Content -Raw C:\scratch\data\hello.txt) -ne 'replaced'){throw 'peer: hello'}; if((Get-Content -Raw C:\scratch\data\settings.asset) -ne 'settings v2'){throw 'peer: settings'}; if(-not (Test-Path C:\scratch\data\settings.asset.meta)){throw 'peer: meta'}; if((Test-Path C:\scratch\data\__Preservation) -or (Test-Path C:\scratch\data\obsolete.txt)){throw 'peer: deleted files visible'}; if(@(Get-ChildItem C:\scratch\Library\Artifacts).Count -ne 500){throw 'peer: churn count'}; if((Get-Content -Raw C:\scratch\Library\Artifacts\1000) -ne 'b1000'){throw 'peer: churn content'}; 'IV_PEER=ok' }
 'fresh' { if((Block C:\scratch\data\large.bin $offset) -ne $a1){throw 'replacement does not see the image'}; if((Get-Item C:\scratch\data\append.bin).Length -ne [long]$a2){throw 'replacement sees the append'}; if(Test-Path C:\scratch\new.txt){throw 'replacement sees new.txt'}; if((Get-Content -Raw C:\scratch\data\hello.txt) -ne "image content$([char]10)"){throw 'replacement: hello'}; if((Get-Content -Raw C:\scratch\data\settings.asset) -ne "settings v1$([char]10)"){throw 'replacement: settings'}; if(-not (Test-Path C:\scratch\data\obsolete.txt)){throw 'replacement: obsolete'}; if((Test-Path C:\scratch\data\Resources) -or (Test-Path C:\scratch\Library)){throw 'replacement sees writes'}; 'IV_FRESH=ok' }
}
`

// Node side on Windows: cumulative bytes written to all physical disks and
// bytes used on C:, after flushing every volume including container scratch.
const imageVolumeWindowsSample = `$ErrorActionPreference='Stop'
$d=@(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk | Where-Object { $_.Name -ne '_Total' -and ($_.Name -split ' ') -contains 'C:' })
if($d.Count -ne 1){throw "expected one physical disk holding C:, found $($d.Count)"}
"IV_WRITTEN=$($d[0].DiskWriteBytesPersec)"
"IV_USED=$((Get-PSDrive C).Used)"
`

const imageVolumeWindowsSync = `$ErrorActionPreference='Stop'
$w=[Diagnostics.Stopwatch]::StartNew(); Get-Volume | Where-Object { $_.FileSystemType -in 'NTFS','ReFS' } | ForEach-Object { Write-VolumeCache -ObjectId $_.ObjectId -ErrorAction SilentlyContinue }; $w.Stop()
"IV_SYNC_US=$([long]($w.Elapsed.Ticks/10))"
`

// The Windows image volume image is built outside the qualification lab by
// BuildKit from testdata/image-volume-windows/windows.Dockerfile, the same
// recipe as the unity-plugin-overlay windows/amd64 image, and reaches the node
// as an OCI archive split into parts on the offline media, since ISO 9660
// files stop at 4 GiB. The parts are joined on C:, checked against the
// archive digest from the media, and imported by ctr under the name its
// index.json annotates.
func imageVolumeWindowsImageScript(ctr []string, snapshotter windowsSnapshotter) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$v=Get-Volume -FileSystemLabel LCQUAL; $media="$($v.DriveLetter):\"
$want=(Get-Content -Raw ($media+'image-volume-windows.tar.sha256')).Trim().Split(' ')[0]
$parts=@(Get-ChildItem -LiteralPath $media -Filter 'image-volume-windows.tar.part-*' | Sort-Object Name)
if($parts.Count -lt 1){throw 'no image volume archive parts on the media'}
$archive='C:\image-volume-windows.tar'
if(Test-Path $archive){throw 'stale image volume archive'}
$out=[IO.File]::Create($archive); try { foreach($p in $parts){ $in=[IO.File]::OpenRead($p.FullName); try { $in.CopyTo($out, 4194304) } finally { $in.Dispose() } } } finally { $out.Dispose() }
$got=(Get-FileHash -Algorithm SHA256 $archive).Hash.ToLower()
if($got -ne $want){throw "image volume archive digest $got, want $want"}
"IV_ARCHIVE_SHA256=$got"
"IV_ARCHIVE_PARTS=$($parts.Count)"
"IV_FREE_BYTES_BEFORE=$((Get-PSDrive C).Free)"
%s --namespace k8s.io images import --local --snapshotter %s $archive
if($LASTEXITCODE -ne 0){throw 'image import'}
Remove-Item -Force $archive
$fw=[Diagnostics.Stopwatch]::StartNew()
Write-VolumeCache -DriveLetter C
$fw.Stop()
"IV_IMPORT_FLUSH_US=$([long]($fw.Elapsed.Ticks/10))"
"IV_FREE_BYTES_AFTER=$((Get-PSDrive C).Free)"
`, psInvocation(ctr), snapshotter)
}

type imageVolumeLab struct {
	t              *testing.T
	ctx            context.Context
	linux, windows *client.Node
	exec           func(*client.Node, time.Duration, ...string) *labv1.ExecResponse
	try            func(*client.Node, time.Duration, ...string) (*labv1.ExecResponse, error)
	windowsCtr     []string
	windowsSnap    windowsSnapshotter
	backend        linuxStateBackend
	cases          map[string]bool
}

func (l *imageVolumeLab) must(node *client.Node, timeout time.Duration, args ...string) string {
	l.t.Helper()
	r := l.exec(node, timeout, args...)
	if r.ExitCode != 0 {
		l.t.Fatalf("%v: exit %d: %s %s", args, r.ExitCode, r.Stdout, r.Stderr)
	}
	return string(r.Stdout)
}

func (l *imageVolumeLab) sh(timeout time.Duration, script string, args ...string) map[string]string {
	l.t.Helper()
	return l.measurements(l.must(l.linux, timeout, append([]string{"bash", "-c", script, "iv"}, args...)...))
}

func (l *imageVolumeLab) ps(timeout time.Duration, script string) map[string]string {
	l.t.Helper()
	return l.measurements(l.must(l.windows, timeout, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script))
}

func (l *imageVolumeLab) kubectl(timeout time.Duration, args ...string) string {
	l.t.Helper()
	return l.must(l.linux, timeout, append([]string{"k0s", "kubectl", "--request-timeout=" + timeout.String()}, args...)...)
}

func (l *imageVolumeLab) inPod(pod, container string, timeout time.Duration, args ...string) map[string]string {
	l.t.Helper()
	argv := []string{"exec", pod, "-c", container, "--"}
	if strings.HasPrefix(pod, "iv-windows") {
		argv = append(append(argv, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "& {"+imageVolumeWindowsOps+"}"), args...)
	} else {
		argv = append(append(argv, "bash", "-c", imageVolumeLinuxOps, "iv"), args...)
	}
	return l.measurements(l.kubectl(timeout, argv...))
}

func (l *imageVolumeLab) measurements(out string) map[string]string {
	l.t.Helper()
	m, err := parseImageVolumeMeasurements(out)
	if err != nil {
		l.t.Fatal(err)
	}
	return m
}

func (l *imageVolumeLab) readyPod(app, not string) string {
	l.t.Helper()
	deadline := time.Now().Add(10 * time.Minute)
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

func atoi(t *testing.T, m map[string]string, key string) int64 {
	t.Helper()
	v, err := strconv.ParseInt(m[key], 10, 64)
	if err != nil {
		t.Fatalf("%s=%q: %v", key, m[key], err)
	}
	return v
}

// result is one measured operation: its duration inside the container, the
// flush that follows it on the node, and the bytes the node's disk took.
type imageVolumeResult struct {
	QuiesceUS, ContainerUS, SyncUS, WrittenBytes, UsedDelta int64
	Block                                                   string
	Values                                                  map[string]string
}

func (l *imageVolumeLab) report(osName, backend, op string, r imageVolumeResult, extra map[string]string) {
	keys := make([]string, 0, len(extra))
	for k := range extra {
		keys = append(keys, k)
	}
	sortStrings(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, " %s=%s", strings.ToLower(strings.TrimPrefix(k, "IV_")), extra[k])
	}
	l.t.Logf("IMAGE_VOLUME_RESULT os=%s backend=%s op=%s quiesce_us=%d container_us=%d sync_us=%d device_written_bytes=%d used_delta_bytes=%d%s",
		osName, backend, op, r.QuiesceUS, r.ContainerUS, r.SyncUS, r.WrittenBytes, r.UsedDelta, b.String())
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// quiesced runs the gate and fails the case if the node never goes quiet.
func (l *imageVolumeLab) quiesced(m map[string]string) int64 {
	l.t.Helper()
	if m["IV_QUIESCE_OK"] != "1" {
		l.t.Fatalf("node disk did not write under %d B/s over %s within %s: %v", imageVolumeQuiesce.ThresholdBytesPerSecond, imageVolumeQuiesce.Hold, imageVolumeQuiesce.Bound, m)
	}
	if b, ok := m["IV_QUIESCE_BURSTS"]; ok {
		l.t.Logf("IV_QUIESCE_BURSTS us=%s %s", m["IV_QUIESCE_US"], b)
	}
	return atoi(l.t, m, "IV_QUIESCE_US")
}

func (l *imageVolumeLab) linuxMeasured(op func() map[string]string) imageVolumeResult {
	t := l.t
	quiesce := l.quiesced(l.sh(imageVolumeQuiesce.Bound+time.Minute, imageVolumeQuiesce.linuxScript(imageVolumeLinuxWrittenCounter)))
	before := l.sh(time.Minute, imageVolumeLinuxSample)
	m := op()
	sync := l.sh(5*time.Minute, imageVolumeLinuxSync)
	after := l.sh(time.Minute, imageVolumeLinuxSample)
	r := imageVolumeResult{QuiesceUS: quiesce, SyncUS: atoi(t, sync, "IV_SYNC_US"), Block: m["IV_BLOCK"], Values: m,
		WrittenBytes: (atoi(t, after, "IV_SECTORS") - atoi(t, before, "IV_SECTORS")) * 512,
		UsedDelta:    atoi(t, after, "IV_USED") - atoi(t, before, "IV_USED")}
	if _, ok := m["IV_US"]; ok {
		us, err := requireMicroseconds(m, "IV_US")
		if err != nil {
			t.Fatal(err)
		}
		r.ContainerUS = us
	}
	return r
}

func (l *imageVolumeLab) windowsMeasured(op func() map[string]string) imageVolumeResult {
	t := l.t
	quiesce := l.quiesced(l.ps(imageVolumeQuiesce.Bound+quiesceFileScanSeconds*time.Second+2*time.Minute, imageVolumeQuiesce.windowsScript(imageVolumeWindowsWrittenCounter)))
	before := l.ps(time.Minute, imageVolumeWindowsSample)
	m := op()
	sync := l.ps(5*time.Minute, imageVolumeWindowsSync)
	after := l.ps(time.Minute, imageVolumeWindowsSample)
	r := imageVolumeResult{QuiesceUS: quiesce, SyncUS: atoi(t, sync, "IV_SYNC_US"), Block: m["IV_BLOCK"], Values: m,
		WrittenBytes: atoi(t, after, "IV_WRITTEN") - atoi(t, before, "IV_WRITTEN"),
		UsedDelta:    atoi(t, after, "IV_USED") - atoi(t, before, "IV_USED")}
	if _, ok := m["IV_US"]; ok {
		us, err := requireMicroseconds(m, "IV_US")
		if err != nil {
			t.Fatal(err)
		}
		r.ContainerUS = us
	}
	return r
}

// dataPath is where the writable volume's own data lives on the node: the
// overlay upper directory, or the btrfs snapshotter's active subvolume.
func (l *imageVolumeLab) linuxDataPath(key string) string {
	t := l.t
	out := strings.TrimSpace(l.must(l.linux, 10*time.Second, "findmnt", "-n", "-o", "FSTYPE,OPTIONS,FSROOT", "-M", key))
	fields := strings.Fields(out)
	if len(fields) != 3 {
		t.Fatalf("mount at %s: %q", key, out)
	}
	if !strings.Contains(","+fields[1]+",", ",rw,") {
		t.Fatalf("writable volume mounted %s", fields[1])
	}
	switch fields[0] {
	case "overlay":
		for _, o := range strings.Split(fields[1], ",") {
			if dir, ok := strings.CutPrefix(o, "upperdir="); ok {
				return dir
			}
		}
	case "btrfs":
		return "/var/lib/k0s" + fields[2]
	}
	t.Fatalf("unexpected mount at %s: %q", key, out)
	return ""
}

func (l *imageVolumeLab) linuxCase() {
	t := l.t
	backend := l.backend.String()
	ctr := []string{"k0s", "ctr", "-n", "k8s.io"}
	t.Log(l.must(l.linux, time.Minute, "sh", "-c", "uname -r; cat /sys/module/overlay/parameters/metacopy; findmnt -n -o SOURCE,FSTYPE,OPTIONS /var/lib/k0s; command -v filefrag btrfs mkfs.xfs mkfs.btrfs || true; case "+l.backend.FS+" in xfs) xfs_info /var/lib/k0s;; btrfs) btrfs filesystem df /var/lib/k0s;; esac"))
	const dir = "/var/lib/k0s/image-volume-build"
	l.must(l.linux, 20*time.Minute, "sh", "-ec", imageVolumeLinuxImageScript, "build", dir, strconv.Itoa(imageVolumeLargeMiB), imageVolumeLinuxImage)
	images := runtimeimages.Images{Command: ctr, Snapshotter: l.backend.VolumeSnapshotter, LocalImport: true}
	importCtx, cancel := context.WithTimeout(l.ctx, 20*time.Minute)
	err := images.Import(importCtx, l.linux.Commands(), []string{dir + "/image.tar"}, false)
	if err == nil {
		err = images.RequireReady(importCtx, l.linux.Commands(), []string{imageVolumeLinuxImage})
	}
	cancel()
	if err != nil {
		t.Fatalf("Linux image volume image: %v", err)
	}
	l.must(l.linux, time.Minute, "rm", "-rf", dir)
	l.must(l.linux, 5*time.Minute, "sync", "-f", "/var/lib/k0s")

	idle := l.linuxMeasured(func() map[string]string { time.Sleep(10 * time.Second); return nil })
	l.report("linux", backend, "idle-10s", idle, nil)

	l.apply(imageVolumeDeployment("linux", upgradeLinuxImage, imageVolumeLinuxImage))
	pod := l.readyPod("iv-linux", "")
	key := l.one(l.snapshotKeys(l.linux, ctr, l.backend.VolumeSnapshotter), "Linux scratch snapshot")
	if l.backend.VolumeSnapshotter != l.backend.Snapshotter {
		if keys := l.snapshotKeys(l.linux, ctr, l.backend.Snapshotter); len(keys) != 0 {
			t.Fatalf("unexpected image volume snapshots in container root store: %v", keys)
		}
	}
	data := l.linuxDataPath(key)
	original := l.inPod(pod, "writer", time.Minute, "original")
	t.Logf("IMAGE_VOLUME_LINUX_ORIGINAL %v", original)
	l.report("linux", backend, "mounted", imageVolumeResult{}, l.sh(time.Minute, imageVolumeLinuxSpace, data, l.backend.FS))

	var trace map[string]string
	first := l.linuxMeasured(func() map[string]string {
		l.sh(time.Minute, imageVolumeTraceStart)
		m := l.inPod(pod, "writer", 10*time.Minute, "write", strconv.Itoa(imageVolumeWriteBlock))
		trace = l.sh(time.Minute, imageVolumeTraceStop)
		return m
	})
	l.report("linux", backend, "first-write-4k-at-1g-of-2g", first, trace)
	rewrite := l.linuxMeasured(func() map[string]string {
		return l.inPod(pod, "writer", time.Minute, "write", "1")
	})
	l.report("linux", backend, "second-write-4k", rewrite, nil)
	var appendTrace map[string]string
	appended := l.linuxMeasured(func() map[string]string {
		l.sh(time.Minute, imageVolumeTraceStart)
		m := l.inPod(pod, "writer", 10*time.Minute, "append")
		appendTrace = l.sh(time.Minute, imageVolumeTraceStop)
		return m
	})
	l.report("linux", backend, "append-4k-to-2g", appended, appendTrace)
	appendBytes := strconv.FormatInt(atoi(t, original, "IV_APPEND_BYTES")+4096, 10)
	written := l.sh(time.Minute, imageVolumeLinuxSpace, data, l.backend.FS)
	l.report("linux", backend, "volume-space", imageVolumeResult{}, written)

	semantics := l.linuxMeasured(func() map[string]string { return l.inPod(pod, "writer", 5*time.Minute, "semantics") })
	l.report("linux", backend, "unity-semantics-and-1000-file-churn", semantics, semantics.Values)
	l.inPod(pod, "writer", time.Minute, "writer", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	l.inPod(pod, "peer", time.Minute, "peer", first.Block, appendBytes)

	teardown := l.linuxMeasured(func() map[string]string {
		return l.sh(10*time.Minute, `
set -eu
key=$1 data=$2 pod=$3 snapshotter=$4
t0=$(date +%s%N)
k0s kubectl delete pod "$pod" --wait=false >/dev/null
until ! k0s ctr -n k8s.io snapshots --snapshotter "$snapshotter" ls | awk '{print $1}' | grep -qxF "$key"; do sleep 0.2; done
t1=$(date +%s%N)
until test ! -e "$data"; do sleep 0.2; done
t2=$(date +%s%N)
! grep -qF " $key " /proc/mounts
echo "IV_SNAPSHOT_REMOVED_US=$(( (t1 - t0) / 1000 ))"
echo "IV_DATA_REMOVED_US=$(( (t2 - t0) / 1000 ))"
`, key, data, pod, l.backend.VolumeSnapshotter)
	})
	l.report("linux", backend, "teardown", teardown, teardown.Values)
	fresh := l.readyPod("iv-linux", pod)
	l.inPod(fresh, "writer", time.Minute, "fresh", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	if keys := l.snapshotKeys(l.linux, ctr, l.backend.VolumeSnapshotter); len(keys) != 1 || keys[0] == key {
		t.Fatalf("replacement scratch snapshots %v (old %s)", keys, key)
	}
	l.kubectl(2*time.Minute, "delete", "deployment", "iv-linux", "--wait=true")
}

func (l *imageVolumeLab) windowsCase() {
	t := l.t
	built := l.ps(45*time.Minute, imageVolumeWindowsImageScript(l.windowsCtr, l.windowsSnap))
	l.report("windows", "ntfs/"+string(l.windowsSnap), "image-build", imageVolumeResult{}, built)
	images := runtimeimages.Images{Command: l.windowsCtr, Snapshotter: string(l.windowsSnap)}
	if err := images.RequireReady(l.ctx, l.windows.Commands(), []string{imageVolumeWindowsImage}); err != nil {
		t.Fatal(err)
	}

	idle := l.windowsMeasured(func() map[string]string { time.Sleep(10 * time.Second); return nil })
	l.report("windows", "ntfs/"+string(l.windowsSnap), "idle-10s", idle, nil)

	l.apply(imageVolumeDeployment("windows", networkProbeWindowsImage, imageVolumeWindowsImage))
	pod := l.readyPod("iv-windows", "")
	key := l.one(l.snapshotKeys(l.windows, l.windowsCtr, string(l.windowsSnap)), "Windows scratch snapshot")
	mountsOut := l.must(l.windows, time.Minute, append(append([]string(nil), l.windowsCtr...), "snapshots", "--snapshotter", string(l.windowsSnap), "mounts", `C:\iv`, key)...)
	source := windowsSnapshotSource.FindStringSubmatch(mountsOut)
	if source == nil {
		t.Fatalf("no windows-layer mount for %s: %s", key, mountsOut)
	}
	snapshotDir := source[1]
	space := func() map[string]string {
		return l.ps(time.Minute, fmt.Sprintf(`$ErrorActionPreference='Stop'; Get-ChildItem -LiteralPath '%s' -Recurse -File -Force | ForEach-Object { "IV_FILE_$($_.Name.ToUpper().Replace('.','_'))=$($_.Length)" }`, snapshotDir))
	}
	views := l.kubectl(2*time.Minute, "exec", pod, "-c", "writer", "--", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`"IV_TOP_SCRATCH=$((Get-ChildItem -LiteralPath C:\scratch -Force | ForEach-Object Name) -join ';')"; "IV_TOP_PRISTINE=$((Get-ChildItem -LiteralPath C:\pristine -Force | ForEach-Object Name) -join ';')"; "IV_DATA_SCRATCH=$((Get-ChildItem -LiteralPath C:\scratch\data -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')"; "IV_DATA_PRISTINE=$((Get-ChildItem -LiteralPath C:\pristine\data -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name + ':' + $_.Length }) -join ';')"`)
	t.Logf("IMAGE_VOLUME_WINDOWS_VIEWS %s", views)
	original := l.inPod(pod, "writer", 2*time.Minute, "original")
	l.report("windows", "ntfs/"+string(l.windowsSnap), "mounted", imageVolumeResult{}, space())

	first := l.windowsMeasured(func() map[string]string {
		return l.inPod(pod, "writer", 15*time.Minute, "write", "1073741824")
	})
	l.report("windows", "ntfs/"+string(l.windowsSnap), "first-write-4k-at-1g-of-2g", first, nil)
	rewrite := l.windowsMeasured(func() map[string]string {
		return l.inPod(pod, "writer", 2*time.Minute, "write", "4096")
	})
	l.report("windows", "ntfs/"+string(l.windowsSnap), "second-write-4k", rewrite, nil)
	appended := l.windowsMeasured(func() map[string]string {
		return l.inPod(pod, "writer", 15*time.Minute, "append")
	})
	l.report("windows", "ntfs/"+string(l.windowsSnap), "append-4k-to-2g", appended, nil)
	l.report("windows", "ntfs/"+string(l.windowsSnap), "volume-space", imageVolumeResult{}, space())
	appendBytes := strconv.FormatInt(atoi(t, original, "IV_APPEND_BYTES")+4096, 10)
	semantics := l.windowsMeasured(func() map[string]string { return l.inPod(pod, "writer", 10*time.Minute, "semantics") })
	l.report("windows", "ntfs/"+string(l.windowsSnap), "unity-semantics-and-1000-file-churn", semantics, semantics.Values)
	l.inPod(pod, "writer", 2*time.Minute, "writer", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	l.inPod(pod, "peer", 2*time.Minute, "peer", first.Block, appendBytes)

	teardown := l.windowsMeasured(func() map[string]string {
		w := time.Now()
		l.kubectl(time.Minute, "delete", "pod", pod, "--wait=false")
		deadline := w.Add(5 * time.Minute)
		for {
			gone := true
			for _, k := range l.snapshotKeys(l.windows, l.windowsCtr, string(l.windowsSnap)) {
				gone = gone && k != key
			}
			if gone && l.exec(l.windows, 30*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", fmt.Sprintf(`if (Test-Path -LiteralPath '%s') { exit 1 }`, snapshotDir)).ExitCode == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("Windows scratch snapshot %s (%s) not reclaimed", key, snapshotDir)
			}
			time.Sleep(time.Second)
		}
		return map[string]string{"IV_RECLAIMED_WITHIN_US": strconv.FormatInt(time.Since(w).Microseconds(), 10)}
	})
	l.report("windows", "ntfs/"+string(l.windowsSnap), "teardown", teardown, teardown.Values)
	fresh := l.readyPod("iv-windows", pod)
	l.inPod(fresh, "writer", 2*time.Minute, "fresh", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	l.kubectl(3*time.Minute, "delete", "deployment", "iv-windows", "--wait=true")

}

// The node-level prototypes below present their per-pod scratch at C:\scratch
// on the node and run the container cases' own operations there
// (imageVolumeWindowsOps), so every number is comparable with the vhdx
// scratch layer. Their base holds the same files as the image.
const imageVolumePrototypeBase = `function DiskPart([string[]]$lines) { $f=Join-Path $env:TEMP 'iv-diskpart.txt'; [IO.File]::WriteAllLines($f,$lines); $o = diskpart.exe /s $f; if($LASTEXITCODE -ne 0){throw ($o -join ' ')} }
function Build-Base([string]$dir, [int]$mib) {
  New-Item -ItemType Directory "$dir\data" | Out-Null
  $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $buf=New-Object byte[] 4194304
  foreach($f in 'large','append'){ $s=[IO.File]::Create("$dir\data\$f.bin"); try { for($i=0;$i -lt ($mib/4);$i++){ $rng.GetBytes($buf); $s.Write($buf,0,$buf.Length) } } finally { $s.Dispose() } }
  $utf8=New-Object Text.UTF8Encoding $false; $nl=[string][char]10
  [IO.File]::WriteAllText("$dir\data\hello.txt", 'image content'+$nl, $utf8)
  [IO.File]::WriteAllText("$dir\data\settings.asset", 'settings v1'+$nl, $utf8)
  [IO.File]::WriteAllText("$dir\data\obsolete.txt", 'obsolete'+$nl, $utf8)
}
function Us($w) { [long]($w.Elapsed.Ticks/10) }
`

// vhdxCase prototypes a writable image volume as a VHDX differencing disk: a
// read-only base VHDX holding the image's files and a child per pod, mounted
// at C:\scratch. Copy-on-write is at the virtual disk's block granularity,
// below NTFS.
const imageVolumeVHDXSetup = imageVolumePrototypeBase + `$ErrorActionPreference='Stop'
$root='C:\ivvhd'
if((Test-Path $root) -or (Test-Path C:\scratch)){throw 'stale prototype directory'}
New-Item -ItemType Directory -Force "$root\base",C:\scratch | Out-Null
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart @("create vdisk file=$root\base.vhdx maximum=8192 type=expandable","select vdisk file=$root\base.vhdx","attach vdisk","create partition primary","format fs=ntfs quick label=ivbase","assign mount=$root\base")
Build-Base "$root\base" %d
DiskPart @("select vdisk file=$root\base.vhdx","select partition 1","remove mount=$root\base","detach vdisk")
Set-ItemProperty "$root\base.vhdx" -Name IsReadOnly -Value $true
$w.Stop()
"IV_BASE_BUILD_US=$(Us $w)"
"IV_BASE_VHDX_BYTES=$((Get-Item $root\base.vhdx).Length)"
$w=[Diagnostics.Stopwatch]::StartNew()
Write-VolumeCache -DriveLetter C
$w.Stop()
"IV_BASE_FLUSH_US=$(Us $w)"
`

// One pod's volume: create the child, attach it and mount it at C:\scratch.
const imageVolumeVHDXAttach = imageVolumePrototypeBase + `$ErrorActionPreference='Stop'
$root='C:\ivvhd'
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart @("create vdisk file=$root\child.vhdx parent=$root\base.vhdx")
$w.Stop(); "IV_CREATE_US=$(Us $w)"
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart @("select vdisk file=$root\child.vhdx","attach vdisk","select partition 1","assign mount=C:\scratch")
$w.Stop(); "IV_ATTACH_US=$(Us $w)"
"IV_CHILD_VHDX_BYTES=$((Get-Item $root\child.vhdx).Length)"
if(-not (Test-Path C:\scratch\data\large.bin)){throw 'child does not show the base content'}
`

const imageVolumeVHDXDetach = imageVolumePrototypeBase + `$ErrorActionPreference='Stop'
$root='C:\ivvhd'
"IV_CHILD_VHDX_BYTES=$((Get-Item $root\child.vhdx).Length)"
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart @("select vdisk file=$root\child.vhdx","select partition 1","remove mount=C:\scratch","detach vdisk")
$w.Stop(); "IV_DETACH_US=$(Us $w)"
$w=[Diagnostics.Stopwatch]::StartNew()
Remove-Item "$root\child.vhdx"
$w.Stop(); "IV_DELETE_US=$(Us $w)"
`

const imageVolumeVHDXCleanup = `$ErrorActionPreference='Stop'
Set-ItemProperty C:\ivvhd\base.vhdx -Name IsReadOnly -Value $false
Remove-Item -Recurse -Force C:\ivvhd
Remove-Item -Force C:\scratch
`

// imageVolumeOnNode runs one of the container cases' operations against the
// node's C:\scratch.
func imageVolumeOnNode(op ...string) string {
	return "& {" + imageVolumeWindowsOps + "} " + strings.Join(op, " ")
}

// prototypeOps measures the container cases' write, rewrite, append and Unity
// operations against C:\scratch and reports them under backend.
func (l *imageVolumeLab) prototypeOps(backend string, sample string) {
	for _, op := range []struct {
		name string
		args []string
	}{
		{"first-write-4k-at-1g-of-2g", []string{"write", "1073741824"}},
		{"second-write-4k", []string{"write", "4096"}},
		{"append-4k-to-2g", []string{"append"}},
		{"unity-semantics-and-1000-file-churn", []string{"semantics"}},
	} {
		r := l.windowsMeasured(func() map[string]string { return l.ps(15*time.Minute, imageVolumeOnNode(op.args...)) })
		extra := l.ps(time.Minute, sample)
		for k, v := range r.Values {
			if k == "IV_SEMANTICS_US" || k == "IV_CHURN_US" || k == "IV_CROSS_VOLUME_REPLACE" {
				extra[k] = v
			}
		}
		l.report("windows", backend, op.name, r, extra)
	}
}

// prototypeLoop times imageVolumePodLoops pod lifetimes: attach, one 4 KiB
// write into the large file, detach and reclaim.
const imageVolumePodLoops = 5

func (l *imageVolumeLab) prototypeLoop(backend, attach, detach string) {
	for i := 1; i <= imageVolumePodLoops; i++ {
		var values map[string]string
		r := l.windowsMeasured(func() map[string]string {
			values = l.ps(10*time.Minute, attach)
			for k, v := range l.ps(10*time.Minute, imageVolumeOnNode("write", "1073741824")) {
				if k == "IV_US" {
					values["IV_WRITE_US"] = v
				}
			}
			for k, v := range l.ps(10*time.Minute, detach) {
				values[k] = v
			}
			return values
		})
		l.report("windows", backend, fmt.Sprintf("pod-loop-%d", i), r, values)
	}
}

func (l *imageVolumeLab) vhdxCase() {
	const backend = "vhdx-differencing"
	setup := l.ps(45*time.Minute, fmt.Sprintf(imageVolumeVHDXSetup, imageVolumeLargeMiB))
	l.report("windows", backend, "setup", imageVolumeResult{}, setup)
	attached := l.windowsMeasured(func() map[string]string { return l.ps(10*time.Minute, imageVolumeVHDXAttach) })
	l.report("windows", backend, "attach", attached, attached.Values)
	probe := l.exec(l.windows, 30*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `fsutil fsinfo sectorinfo C:\scratch | Select-String 'Granularity|Alignment'; Get-Volume -FilePath C:\scratch\data | Format-List FileSystemLabel,FileSystemType,AllocationUnitSize`)
	l.t.Logf("VHDX child volume: %s %s", probe.Stdout, probe.Stderr)
	l.prototypeOps(backend, `"IV_CHILD_VHDX_BYTES=$((Get-Item C:\ivvhd\child.vhdx).Length)"`)
	teardown := l.windowsMeasured(func() map[string]string { return l.ps(10*time.Minute, imageVolumeVHDXDetach) })
	l.report("windows", backend, "teardown", teardown, teardown.Values)
	l.prototypeLoop(backend, imageVolumeVHDXAttach, imageVolumeVHDXDetach)
	l.must(l.windows, 5*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", imageVolumeVHDXCleanup)
}

// refsCase prototypes a writable image volume as a ReFS block clone: the
// image's files live once on a ReFS volume, and each pod gets a directory
// tree whose files share every cluster with them through
// FSCTL_DUPLICATE_EXTENTS_TO_FILE, presented at C:\scratch by a junction.
// ReFS copies a cluster on its first write. The ReFS volume is a VHDX on C:,
// so the node's C: counters still see every byte it writes.
const imageVolumeRefsClone = `Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class RefsClone {
  [StructLayout(LayoutKind.Sequential)]
  struct DuplicateExtentsData { public IntPtr FileHandle; public long SourceFileOffset; public long TargetFileOffset; public long ByteCount; }
  const uint FsctlDuplicateExtentsToFile = 0x00098344;
  const uint FsctlSetSparse = 0x000900C4;
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, ref DuplicateExtentsData input, int inputSize, IntPtr output, int outputSize, out int returned, IntPtr overlapped);
  [DllImport("kernel32.dll", SetLastError = true)]
  static extern bool DeviceIoControl(SafeFileHandle h, uint code, IntPtr input, int inputSize, IntPtr output, int outputSize, out int returned, IntPtr overlapped);
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  static extern bool GetDiskFreeSpace(string root, out uint sectorsPerCluster, out uint bytesPerSector, out uint freeClusters, out uint totalClusters);
  public static long Cluster(string root) {
    uint spc, bps, f, t;
    if (!GetDiskFreeSpace(root, out spc, out bps, out f, out t)) throw new System.ComponentModel.Win32Exception();
    return (long)spc * bps;
  }
  public static int Tree(string src, string dst, long cluster) {
    Directory.CreateDirectory(dst);
    int files = 0;
    foreach (var d in Directory.GetDirectories(src)) files += Tree(d, Path.Combine(dst, Path.GetFileName(d)), cluster);
    foreach (var f in Directory.GetFiles(src)) { File(f, Path.Combine(dst, Path.GetFileName(f)), cluster); files++; }
    return files;
  }
  static void File(string src, string dst, long cluster) {
    using (var s = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.Read))
    using (var d = new FileStream(dst, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None)) {
      long length = s.Length;
      int r;
      if ((System.IO.File.GetAttributes(src) & FileAttributes.SparseFile) != 0 && !DeviceIoControl(d.SafeFileHandle, FsctlSetSparse, IntPtr.Zero, 0, IntPtr.Zero, 0, out r, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
      d.SetLength(length);
      const long chunk = 1L << 30;
      for (long o = 0; o < length; o += chunk) {
        long n = Math.Min(chunk, length - o);
        var x = new DuplicateExtentsData { FileHandle = s.SafeFileHandle.DangerousGetHandle(), SourceFileOffset = o, TargetFileOffset = o, ByteCount = (n + cluster - 1) / cluster * cluster };
        if (!DeviceIoControl(d.SafeFileHandle, FsctlDuplicateExtentsToFile, ref x, Marshal.SizeOf(x), IntPtr.Zero, 0, out r, IntPtr.Zero)) throw new System.ComponentModel.Win32Exception();
      }
    }
  }
}
'@
`

const imageVolumeRefsSetup = imageVolumePrototypeBase + `$ErrorActionPreference='Stop'
$root='C:\ivrefs'
if((Test-Path $root) -or (Test-Path C:\scratch)){throw 'stale prototype directory'}
New-Item -ItemType Directory -Force "$root\vol" | Out-Null
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart @("create vdisk file=$root\refs.vhdx maximum=16384 type=expandable","select vdisk file=$root\refs.vhdx","attach vdisk","create partition primary","format fs=refs quick label=ivrefs","assign mount=$root\vol")
$w.Stop(); "IV_VOLUME_US=$(Us $w)"
$v=Get-Volume -FilePath "$root\vol"
if($v.FileSystemType -ne 'ReFS'){throw "expected ReFS, found $($v.FileSystemType)"}
"IV_ALLOCATION_UNIT=$($v.AllocationUnitSize)"
$w=[Diagnostics.Stopwatch]::StartNew()
Build-Base "$root\vol\base" %d
$w.Stop(); "IV_BASE_BUILD_US=$(Us $w)"
"IV_REFS_FREE=$((Get-Volume -FilePath "$root\vol").SizeRemaining)"
"IV_REFS_VHDX_BYTES=$((Get-Item $root\refs.vhdx).Length)"
`

// One pod's volume: clone the base tree and present it at C:\scratch.
const imageVolumeRefsAttach = imageVolumePrototypeBase + imageVolumeRefsClone + `$ErrorActionPreference='Stop'
$vol='C:\ivrefs\vol'
$before=(Get-Volume -FilePath $vol).SizeRemaining
$w=[Diagnostics.Stopwatch]::StartNew()
$files=[RefsClone]::Tree("$vol\base", "$vol\pod", [RefsClone]::Cluster("$vol\"))
New-Item -ItemType Junction -Path C:\scratch -Target "$vol\pod" | Out-Null
$w.Stop(); "IV_CLONE_US=$(Us $w)"; "IV_CLONED_FILES=$files"
"IV_REFS_USED_BY_CLONE=$($before-(Get-Volume -FilePath $vol).SizeRemaining)"
$h={ param($p) $s=[IO.File]::OpenRead($p); try { [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($s)).Replace('-','') } finally { $s.Dispose() } }
foreach($f in 'hello.txt','settings.asset','obsolete.txt'){ if((& $h "$vol\base\data\$f") -ne (& $h "C:\scratch\data\$f")){throw "clone of $f differs"} }
`

const imageVolumeRefsDetach = `$ErrorActionPreference='Stop'
$vol='C:\ivrefs\vol'
$before=(Get-Volume -FilePath $vol).SizeRemaining
$w=[Diagnostics.Stopwatch]::StartNew()
[IO.Directory]::Delete('C:\scratch')
Remove-Item -Recurse -Force "$vol\pod"
$w.Stop(); "IV_DELETE_US=$([long]($w.Elapsed.Ticks/10))"
"IV_REFS_FREED=$((Get-Volume -FilePath $vol).SizeRemaining-$before)"
`

// The base must be untouched by the pod's writes and the pod must hold them.
const imageVolumeRefsIsolation = `$ErrorActionPreference='Stop'
function Block($p, $o) { $s=[IO.File]::Open($p,'Open','Read','ReadWrite'); try { $b=New-Object byte[] 4096; $null=$s.Seek($o,'Begin'); $n=0; while($n -lt 4096){ $r=$s.Read($b,$n,4096-$n); if($r -le 0){throw 'short read'}; $n+=$r }; [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower() } finally { $s.Dispose() } }
if((Block C:\ivrefs\vol\base\data\large.bin 1073741824) -ne $args[0]){throw 'base changed or clone did not start from the base'}
if((Block C:\scratch\data\large.bin 1073741824) -ne $args[1]){throw 'pod does not hold its write'}
if((Get-Item C:\ivrefs\vol\base\data\append.bin).Length -ne (Get-Item C:\scratch\data\append.bin).Length-4096){throw 'append leaked into the base or missing'}
'IV_ISOLATION=ok'
`

const imageVolumeRefsCleanup = `$ErrorActionPreference='Stop'
$root='C:\ivrefs'
[IO.File]::WriteAllLines("$env:TEMP\iv-diskpart.txt", @("select vdisk file=$root\refs.vhdx","select partition 1","remove mount=$root\vol","detach vdisk"))
$o = diskpart.exe /s "$env:TEMP\iv-diskpart.txt"; if($LASTEXITCODE -ne 0){throw ($o -join ' ')}
Remove-Item -Recurse -Force $root
`

func (l *imageVolumeLab) refsCase() {
	const backend = "refs-block-clone"
	setup := l.ps(45*time.Minute, fmt.Sprintf(imageVolumeRefsSetup, imageVolumeLargeMiB))
	l.report("windows", backend, "setup", imageVolumeResult{}, setup)
	original := l.ps(time.Minute, imageVolumeOnNodeBlock(`C:\ivrefs\vol\base\data\large.bin`))
	attached := l.windowsMeasured(func() map[string]string { return l.ps(10*time.Minute, imageVolumeRefsAttach) })
	l.report("windows", backend, "attach", attached, attached.Values)
	free := `"IV_REFS_FREE=$((Get-Volume -FilePath C:\ivrefs\vol).SizeRemaining)"; "IV_REFS_VHDX_BYTES=$((Get-Item C:\ivrefs\refs.vhdx).Length)"`
	l.prototypeOps(backend, free)
	written := l.ps(time.Minute, imageVolumeOnNodeBlock(`C:\scratch\data\large.bin`))
	l.ps(time.Minute, "& {"+imageVolumeRefsIsolation+"} "+original["IV_BLOCK"]+" "+written["IV_BLOCK"])
	teardown := l.windowsMeasured(func() map[string]string { return l.ps(10*time.Minute, imageVolumeRefsDetach) })
	l.report("windows", backend, "teardown", teardown, teardown.Values)
	l.prototypeLoop(backend, imageVolumeRefsAttach, imageVolumeRefsDetach)
	l.must(l.windows, 5*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", imageVolumeRefsCleanup)
}

// imageVolumeOnNodeBlock hashes the 4 KiB block 1 GiB into a file.
func imageVolumeOnNodeBlock(path string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'; $s=[IO.File]::Open('%s','Open','Read','ReadWrite'); try { $b=New-Object byte[] 4096; $null=$s.Seek(1073741824,'Begin'); $n=0; while($n -lt 4096){ $r=$s.Read($b,$n,4096-$n); if($r -le 0){throw 'short read'}; $n+=$r }; "IV_BLOCK=$([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower())" } finally { $s.Dispose() }`, path)
}

func (l *imageVolumeLab) qualify() {
	l.kubeletGate("linux")
	l.kubeletGate("windows")
	if l.cases["linux"] {
		l.linuxCase()
	}
	if l.cases["product"] {
		l.productCase()
	}
	if l.cases["delta"] {
		l.deltaCase()
	}
	if l.cases["clone"] {
		l.cloneCase()
	}
	if l.cases["windows-image-volume"] {
		l.windowsCase()
	}
	if l.cases["vhdx"] {
		l.vhdxCase()
	}
	if l.cases["refs"] {
		l.refsCase()
	}
	if l.cases["hostprocess"] {
		l.hostProcessCase()
	}
	if l.cases["reconfigure"] {
		l.reconfigureCase()
	}
	l.t.Log("IMAGE_VOLUME_WRITABLE_COMPLETE")
}

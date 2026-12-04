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
	if _, err := readImageVolumeCases(os.Getenv); err != nil {
		t.Fatal(err)
	}
	qualifyK0sWindowsNetworkModeWith(t, false, false, false, true)
}

func readImageVolumeCases(getenv func(string) string) (map[string]bool, error) {
	cases := map[string]bool{}
	for _, c := range strings.Split(getenv("LABCONTAINERS_IMAGE_VOLUME_CASES"), ",") {
		switch c {
		case "linux", "windows":
			cases[c] = true
		default:
			return nil, fmt.Errorf("LABCONTAINERS_IMAGE_VOLUME_CASES must list linux and/or windows, not %q", c)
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
for f in vfs_clone_file_range do_clone_file_range vfs_copy_file_range do_splice_direct xfs_file_remap_range btrfs_remap_file_range ovl_copy_up_flags ovl_copy_up_with_data; do
  echo "$f" >> set_ftrace_filter 2>/dev/null || true
done
echo "IV_TRACED=$(tr '\n' ' ' < set_ftrace_filter)"
echo function > current_tracer
echo 1 > tracing_on
`

const imageVolumeTraceStop = `
set -eu
cd /sys/kernel/tracing
echo 0 > tracing_on
for f in vfs_clone_file_range do_clone_file_range vfs_copy_file_range do_splice_direct xfs_file_remap_range btrfs_remap_file_range ovl_copy_up_flags ovl_copy_up_with_data; do
  echo "IV_CALLS_$(echo "$f" | tr a-z A-Z)=$(grep -E '^ +(dd|cat)-[0-9]+ ' trace | grep -c " $f <-" || true)"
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
$d=Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
"IV_WRITTEN=$($d.DiskWriteBytesPersec)"
"IV_USED=$((Get-PSDrive C).Used)"
`

const imageVolumeWindowsSync = `$ErrorActionPreference='Stop'
$w=[Diagnostics.Stopwatch]::StartNew(); Get-Volume | Where-Object { $_.FileSystemType -eq 'NTFS' } | ForEach-Object { Write-VolumeCache -ObjectId $_.ObjectId -ErrorAction SilentlyContinue }; $w.Stop()
"IV_SYNC_US=$([long]($w.Elapsed.Ticks/10))"
`

// The Windows image volume image: servercore plus one layer holding the same
// two 2 GiB random files and text file as the Linux image. The layer is a
// Windows layer tar (Files/...), built with the OS tar, stacked on the
// servercore layers already in the content store, and streamed into ctr.
func imageVolumeWindowsImageScript(ctr, base string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$ctr='%s'; $base='%s'; $name='%s'; $mib=%d
$root='C:\ivimg'
if(Test-Path $root){throw 'stale image build directory'}
$data="$root\layer\Files\data"; $layout="$root\layout"; $blobs="$layout\blobs\sha256"
New-Item -ItemType Directory -Force $data,$blobs,"$root\layer\Hives" | Out-Null
"IV_FREE_BYTES_BEFORE=$((Get-PSDrive C).Free)"
$rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $buf=New-Object byte[] 4194304
foreach($f in 'large','append'){ $s=[IO.File]::Create("$data\$f.bin"); try { for($i=0;$i -lt ($mib/4);$i++){ $rng.GetBytes($buf); $s.Write($buf,0,$buf.Length) } } finally { $s.Dispose() } }
[IO.File]::WriteAllText("$data\hello.txt","image content`+"`n"+`")
[IO.File]::WriteAllText("$data\settings.asset","settings v1`+"`n"+`")
[IO.File]::WriteAllText("$data\obsolete.txt","obsolete`+"`n"+`")
function Get($d) { $o = & $ctr --namespace k8s.io content get $d; if($LASTEXITCODE -ne 0){throw "content get $d"}; ($o -join "`+"`n"+`") }
function Put($text) { $b=[Text.UTF8Encoding]::new($false).GetBytes($text); $h=[BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($b)).Replace('-','').ToLower(); [IO.File]::WriteAllBytes("$blobs\$h",$b); @{digest="sha256:$h"; size=$b.Length} }
$line = & $ctr --namespace k8s.io images ls | Where-Object { ($_ -split '\s+')[0] -eq $base }
if(-not $line){throw "$base not in the image store"}
$top=($line -split '\s+')[2]
$doc=Get $top | ConvertFrom-Json
if($doc.manifests){ $m=$doc.manifests | Where-Object { $_.platform.os -eq 'windows' -and $_.platform.architecture -eq 'amd64' } | Select-Object -First 1; $manifest=Get $m.digest | ConvertFrom-Json } else { $manifest=$doc }
$config=Get $manifest.config.digest | ConvertFrom-Json
Push-Location "$root\layer"; tar.exe -cf "$root\layer.tar" Hives Files; if($LASTEXITCODE -ne 0){throw 'tar layer'}; Pop-Location
Remove-Item -Recurse -Force "$root\layer"
$layer=(Get-FileHash -Algorithm SHA256 "$root\layer.tar").Hash.ToLower(); $layerSize=(Get-Item "$root\layer.tar").Length
Move-Item "$root\layer.tar" "$blobs\$layer"
$config.rootfs.diff_ids = @($config.rootfs.diff_ids) + "sha256:$layer"
$c=Put ($config | ConvertTo-Json -Depth 32 -Compress)
$layers=@($manifest.layers) + [pscustomobject]@{mediaType='application/vnd.oci.image.layer.v1.tar'; digest="sha256:$layer"; size=$layerSize}
$mf=Put ([pscustomobject]@{schemaVersion=2; mediaType='application/vnd.oci.image.manifest.v1+json'; config=[pscustomobject]@{mediaType='application/vnd.oci.image.config.v1+json'; digest=$c.digest; size=$c.size}; layers=$layers} | ConvertTo-Json -Depth 32 -Compress)
$index=[pscustomobject]@{schemaVersion=2; manifests=@([pscustomobject]@{mediaType='application/vnd.oci.image.manifest.v1+json'; digest=$mf.digest; size=$mf.size; platform=[pscustomobject]@{architecture='amd64'; os='windows'; 'os.version'=$config.'os.version'}; annotations=[pscustomobject]@{'io.containerd.image.name'=$name}})}
[IO.File]::WriteAllText("$layout\index.json", ($index | ConvertTo-Json -Depth 32 -Compress))
[IO.File]::WriteAllText("$layout\oci-layout", '{"imageLayoutVersion":"1.0.0"}')
cmd.exe /c "tar.exe -cf - -C $layout oci-layout index.json blobs | `+"`"+`"$ctr`+"`"+`" --namespace k8s.io images import --local --snapshotter windows -"
if($LASTEXITCODE -ne 0){throw 'image import'}
Remove-Item -Recurse -Force $root
"IV_LAYER=sha256:$layer"
"IV_FREE_BYTES_AFTER=$((Get-PSDrive C).Free)"
`, ctr, base, imageVolumeWindowsImage, imageVolumeLargeMiB)
}

type imageVolumeLab struct {
	t              *testing.T
	ctx            context.Context
	linux, windows *client.Node
	exec           func(*client.Node, time.Duration, ...string) *labv1.ExecResponse
	windowsCtr     []string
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
	ContainerUS, SyncUS, WrittenBytes, UsedDelta int64
	Block                                        string
	Values                                       map[string]string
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
	l.t.Logf("IMAGE_VOLUME_RESULT os=%s backend=%s op=%s container_us=%d sync_us=%d device_written_bytes=%d used_delta_bytes=%d%s",
		osName, backend, op, r.ContainerUS, r.SyncUS, r.WrittenBytes, r.UsedDelta, b.String())
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

func (l *imageVolumeLab) linuxMeasured(op func() map[string]string) imageVolumeResult {
	t := l.t
	before := l.sh(time.Minute, imageVolumeLinuxSample)
	m := op()
	sync := l.sh(5*time.Minute, imageVolumeLinuxSync)
	after := l.sh(time.Minute, imageVolumeLinuxSample)
	r := imageVolumeResult{SyncUS: atoi(t, sync, "IV_SYNC_US"), Block: m["IV_BLOCK"], Values: m,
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
	before := l.ps(time.Minute, imageVolumeWindowsSample)
	m := op()
	sync := l.ps(5*time.Minute, imageVolumeWindowsSync)
	after := l.ps(time.Minute, imageVolumeWindowsSample)
	r := imageVolumeResult{SyncUS: atoi(t, sync, "IV_SYNC_US"), Block: m["IV_BLOCK"], Values: m,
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
	images := runtimeimages.Images{Command: ctr, Snapshotter: l.backend.Snapshotter}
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
	key := l.one(l.snapshotKeys(l.linux, ctr, l.backend.Snapshotter), "Linux scratch snapshot")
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
`, key, data, pod, l.backend.Snapshotter)
	})
	l.report("linux", backend, "teardown", teardown, teardown.Values)
	fresh := l.readyPod("iv-linux", pod)
	l.inPod(fresh, "writer", time.Minute, "fresh", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	if keys := l.snapshotKeys(l.linux, ctr, l.backend.Snapshotter); len(keys) != 1 || keys[0] == key {
		t.Fatalf("replacement scratch snapshots %v (old %s)", keys, key)
	}
	l.kubectl(2*time.Minute, "delete", "deployment", "iv-linux", "--wait=true")
}

var windowsLayerSource = regexp.MustCompile(`-t windows-layer (\S+)`)

func (l *imageVolumeLab) windowsCase() {
	t := l.t
	ctr := strings.Join(l.windowsCtr[:1], "")
	built := l.ps(45*time.Minute, imageVolumeWindowsImageScript(ctr, networkProbeWindowsImage))
	l.report("windows", "windows", "image-build", imageVolumeResult{}, built)
	images := runtimeimages.Images{Command: l.windowsCtr, Snapshotter: "windows"}
	if err := images.RequireReady(l.ctx, l.windows.Commands(), []string{imageVolumeWindowsImage}); err != nil {
		t.Fatal(err)
	}

	idle := l.windowsMeasured(func() map[string]string { time.Sleep(10 * time.Second); return nil })
	l.report("windows", "windows", "idle-10s", idle, nil)

	l.apply(imageVolumeDeployment("windows", networkProbeWindowsImage, imageVolumeWindowsImage))
	pod := l.readyPod("iv-windows", "")
	key := l.one(l.snapshotKeys(l.windows, l.windowsCtr, "windows"), "Windows scratch snapshot")
	mountsOut := l.must(l.windows, time.Minute, append(append([]string(nil), l.windowsCtr...), "snapshots", "--snapshotter", "windows", "mounts", `C:\iv`, key)...)
	source := windowsLayerSource.FindStringSubmatch(mountsOut)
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
	l.report("windows", "windows", "mounted", imageVolumeResult{}, space())

	first := l.windowsMeasured(func() map[string]string {
		return l.inPod(pod, "writer", 15*time.Minute, "write", "1073741824")
	})
	l.report("windows", "windows", "first-write-4k-at-1g-of-2g", first, nil)
	rewrite := l.windowsMeasured(func() map[string]string {
		return l.inPod(pod, "writer", 2*time.Minute, "write", "4096")
	})
	l.report("windows", "windows", "second-write-4k", rewrite, nil)
	appended := l.windowsMeasured(func() map[string]string {
		return l.inPod(pod, "writer", 15*time.Minute, "append")
	})
	l.report("windows", "windows", "append-4k-to-2g", appended, nil)
	l.report("windows", "windows", "volume-space", imageVolumeResult{}, space())
	appendBytes := strconv.FormatInt(atoi(t, original, "IV_APPEND_BYTES")+4096, 10)
	semantics := l.windowsMeasured(func() map[string]string { return l.inPod(pod, "writer", 10*time.Minute, "semantics") })
	l.report("windows", "windows", "unity-semantics-and-1000-file-churn", semantics, semantics.Values)
	l.inPod(pod, "writer", 2*time.Minute, "writer", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	l.inPod(pod, "peer", 2*time.Minute, "peer", first.Block, appendBytes)

	teardown := l.windowsMeasured(func() map[string]string {
		w := time.Now()
		l.kubectl(time.Minute, "delete", "pod", pod, "--wait=false")
		deadline := w.Add(5 * time.Minute)
		for {
			gone := true
			for _, k := range l.snapshotKeys(l.windows, l.windowsCtr, "windows") {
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
	l.report("windows", "windows", "teardown", teardown, teardown.Values)
	fresh := l.readyPod("iv-windows", pod)
	l.inPod(fresh, "writer", 2*time.Minute, "fresh", original["IV_ORIGINAL"], original["IV_APPEND_BYTES"])
	l.kubectl(3*time.Minute, "delete", "deployment", "iv-windows", "--wait=true")

	l.vhdxCase()
}

// vhdxCase prototypes a writable image volume as a VHDX differencing disk: a
// base VHDX holding the image's files, and a child per pod. Copy-on-write is
// at the virtual disk's block granularity, below NTFS. It is measured on the
// node with the same operations as the container cases.
const imageVolumeVHDXSetup = `$ErrorActionPreference='Stop'
$root='C:\ivvhd'
if(Test-Path $root){throw 'stale VHDX prototype directory'}
New-Item -ItemType Directory -Force "$root\base","$root\child" | Out-Null
function DiskPart($text) { $f="$root\dp.txt"; [IO.File]::WriteAllText($f,$text); $o = diskpart.exe /s $f; if($LASTEXITCODE -ne 0){throw ($o -join "`+"`n"+`")} }
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart "create vdisk file=$root\base.vhdx maximum=8192 type=expandable`+"`r`n"+`select vdisk file=$root\base.vhdx`+"`r`n"+`attach vdisk`+"`r`n"+`create partition primary`+"`r`n"+`format fs=ntfs quick label=ivbase`+"`r`n"+`assign mount=$root\base`+"`r`n"+`"
New-Item -ItemType Directory "$root\base\data" | Out-Null
$rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $buf=New-Object byte[] 4194304
foreach($f in 'large','append'){ $s=[IO.File]::Create("$root\base\data\$f.bin"); try { for($i=0;$i -lt (%d/4);$i++){ $rng.GetBytes($buf); $s.Write($buf,0,$buf.Length) } } finally { $s.Dispose() } }
DiskPart "select vdisk file=$root\base.vhdx`+"`r`n"+`select partition 1`+"`r`n"+`remove mount=$root\base`+"`r`n"+`detach vdisk`+"`r`n"+`"
Set-ItemProperty "$root\base.vhdx" -Name IsReadOnly -Value $true
$w.Stop()
"IV_BASE_BUILD_US=$([long]($w.Elapsed.Ticks/10))"
"IV_BASE_VHDX_BYTES=$((Get-Item $root\base.vhdx).Length)"
$w=[Diagnostics.Stopwatch]::StartNew()
DiskPart "create vdisk file=$root\child.vhdx parent=$root\base.vhdx`+"`r`n"+`select vdisk file=$root\child.vhdx`+"`r`n"+`attach vdisk`+"`r`n"+`select partition 1`+"`r`n"+`assign mount=$root\child`+"`r`n"+`"
$w.Stop()
"IV_CHILD_ATTACH_US=$([long]($w.Elapsed.Ticks/10))"
"IV_CHILD_VHDX_BYTES=$((Get-Item $root\child.vhdx).Length)"
if(-not (Test-Path "$root\child\data\large.bin")){throw 'child does not show the base content'}
`

const imageVolumeVHDXOps = `$ErrorActionPreference='Stop'
$op=$args[0]
$b=New-Object byte[] 4096; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$p = if($op -eq 'append'){'C:\ivvhd\child\data\append.bin'} else {'C:\ivvhd\child\data\large.bin'}
$w=[Diagnostics.Stopwatch]::StartNew(); $s=[IO.File]::Open($p,'Open','ReadWrite','None'); try { if($op -eq 'append'){$null=$s.Seek(0,'End')} else {$null=$s.Seek([long]$args[1],'Begin')}; $s.Write($b,0,4096) } finally { $s.Dispose() }; $w.Stop()
"IV_US=$([long]($w.Elapsed.Ticks/10))"
"IV_CHILD_VHDX_BYTES=$((Get-Item C:\ivvhd\child.vhdx).Length)"
`

const imageVolumeVHDXTeardown = `$ErrorActionPreference='Stop'
$root='C:\ivvhd'
$w=[Diagnostics.Stopwatch]::StartNew()
[IO.File]::WriteAllText("$root\dp.txt","select vdisk file=$root\child.vhdx`+"`r`n"+`select partition 1`+"`r`n"+`remove mount=$root\child`+"`r`n"+`detach vdisk`+"`r`n"+`")
$o = diskpart.exe /s "$root\dp.txt"; if($LASTEXITCODE -ne 0){throw ($o -join "`+"`n"+`")}
Remove-Item "$root\child.vhdx"
$w.Stop()
"IV_RECLAIM_US=$([long]($w.Elapsed.Ticks/10))"
`

func (l *imageVolumeLab) vhdxCase() {
	setup := l.ps(45*time.Minute, fmt.Sprintf(imageVolumeVHDXSetup, imageVolumeLargeMiB))
	l.report("windows", "vhdx-differencing", "setup", imageVolumeResult{}, setup)
	probe := l.exec(l.windows, 30*time.Second, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `fsutil fsinfo sectorinfo C:\ivvhd\child | Select-String 'Granularity|Alignment'; Get-Volume -FilePath C:\ivvhd\child\data | Format-List FileSystemLabel,FileSystemType,AllocationUnitSize`)
	l.t.Logf("VHDX child volume: %s %s", probe.Stdout, probe.Stderr)
	for _, op := range []struct{ name, arg string }{{"first-write-4k-at-1g-of-2g", "write 1073741824"}, {"second-write-4k", "write 4096"}, {"append-4k-to-2g", "append"}} {
		var m map[string]string
		r := l.windowsMeasured(func() map[string]string {
			m = l.ps(10*time.Minute, "& {"+imageVolumeVHDXOps+"} "+op.arg)
			return m
		})
		l.report("windows", "vhdx-differencing", op.name, r, map[string]string{"IV_CHILD_VHDX_BYTES": m["IV_CHILD_VHDX_BYTES"]})
	}
	teardown := l.windowsMeasured(func() map[string]string { return l.ps(5*time.Minute, imageVolumeVHDXTeardown) })
	l.report("windows", "vhdx-differencing", "teardown", teardown, teardown.Values)
	l.must(l.windows, 5*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop'; Set-ItemProperty C:\ivvhd\base.vhdx -Name IsReadOnly -Value $false; Remove-Item -Recurse -Force C:\ivvhd`)
}

func (l *imageVolumeLab) qualify() {
	l.kubeletGate("linux")
	l.kubeletGate("windows")
	if l.cases["linux"] {
		l.linuxCase()
	}
	if l.cases["windows"] {
		l.windowsCase()
	}
	l.t.Log("IMAGE_VOLUME_WRITABLE_COMPLETE")
}

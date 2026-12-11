package main

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The product case mounts source images lfs.appmana.com served for two
// consecutive commits of games-holotable-example (Unity 6000.3.10f1): the
// git-clone producer registered both, 64 path-hash bucket layers each, 63 of
// them shared. The offline media carries them as product-<commit>.tar, the
// e89272d tree one layer per file as per-object-image.tar, the
// materialize-source step unity-gradle-image-writable renders, and a bundle
// of the repository for its git mirror, all listed in product-SHA256SUMS.
var imageVolumeProductCommits = []string{"e89272dbdb59435aa7b5572acba0de7c40b33c77", "a1686cc246f5313647a81be38d8dec6b6a1d2a71"}

const (
	imageVolumeProductRepository = "lfs.appmana.com/d9289878-5b8d-4323-bea8-abffe8a843db"
	imageVolumePerObjectImage    = "lab.local/per-object:e89272d-linux"
	imageVolumeProductVolume     = "source-image"
)

// productDeployment runs the unity-gradle-image-writable pod's mounts: the
// materialize container sees the image root and the workspace's source root;
// the build container sees the workspace with Assets, Packages and
// ProjectSettings mounted from the image by subPath, a Library emptyDir, the
// image root, and the same image read-only as /pristine.
func productDeployment(tag, image string, readOnly bool) *appsv1.Deployment {
	name := "iv-product-" + tag
	replicas, grace := int32(1), int64(1)
	directory := v1.HostPathDirectory
	labels := map[string]string{"app": name}
	container := func(name string, mounts ...v1.VolumeMount) v1.Container {
		return v1.Container{Name: name, Image: upgradeLinuxImage, ImagePullPolicy: v1.PullNever, Command: []string{"sh", "-c", "exec sleep infinity"}, VolumeMounts: mounts}
	}
	fromImage := func(path, subPath string) v1.VolumeMount {
		return v1.VolumeMount{Name: imageVolumeProductVolume, MountPath: path, SubPath: subPath, ReadOnly: readOnly}
	}
	build := []v1.VolumeMount{{Name: "source", MountPath: "/workspace/source"}}
	for _, dir := range []string{"Assets", "Packages", "ProjectSettings"} {
		build = append(build, fromImage("/workspace/source/"+dir, dir))
	}
	build = append(build,
		v1.VolumeMount{Name: "library", MountPath: "/workspace/source/Library"},
		fromImage("/var/run/appmana/source-image", ""),
		v1.VolumeMount{Name: "pristine", MountPath: "/pristine", ReadOnly: true})
	volume := func(name string) v1.Volume {
		return v1.Volume{Name: name, VolumeSource: v1.VolumeSource{Image: &v1.ImageVolumeSource{Reference: image, PullPolicy: v1.PullNever}}}
	}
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
					NodeSelector:                  map[string]string{"kubernetes.io/os": "linux"},
					TerminationGracePeriodSeconds: &grace,
					Volumes: []v1.Volume{
						volume(imageVolumeProductVolume), volume("pristine"),
						{Name: "source", VolumeSource: v1.VolumeSource{EmptyDir: &v1.EmptyDirVolumeSource{}}},
						{Name: "library", VolumeSource: v1.VolumeSource{EmptyDir: &v1.EmptyDirVolumeSource{}}},
						{Name: "media", VolumeSource: v1.VolumeSource{HostPath: &v1.HostPathVolumeSource{Path: "/mnt/qualification", Type: &directory}}},
					},
					Containers: []v1.Container{
						container("materialize",
							fromImage("/var/run/appmana/source-image", ""),
							v1.VolumeMount{Name: "source", MountPath: "/var/run/appmana/source-root"},
							v1.VolumeMount{Name: "media", MountPath: "/media", ReadOnly: true}),
						container("build", build...),
					},
				},
			},
		},
	}
}

// imageVolumeProductOps runs in a product pod's build container. IV_IMAGE is
// the image root, IV_WORKSPACE the project whose Assets, Packages and
// ProjectSettings come from the image, IV_PRISTINE the read-only image.
const imageVolumeProductOps = `
set -eu
now() { t=${EPOCHREALTIME/./}; case $t in ''|*[!0-9]*) echo "no microsecond clock: $t" >&2; exit 1;; esac; echo "$t"; }
block() { dd if="$1" bs=4096 skip="$2" count=1 2>/dev/null | sha256sum | cut -d' ' -f1; }
op=$1; shift
case $op in
largest)
  line=$(cd "$IV_PRISTINE" && find Assets -type f -exec stat -c "%s$(printf '\t')%n" {} + | LC_ALL=C sort -t "$(printf '\t')" -k1,1nr -k2,2 | head -1)
  echo "IV_SIZE=${line%%	*}"; echo "IV_PATH=${line#*	}";;
write)
  head -c 4096 /dev/urandom > /tmp/block
  t0=$(now); dd if=/tmp/block of="$IV_WORKSPACE/$1" bs=4096 seek="$2" count=1 conv=notrunc 2>/dev/null; t1=$(now)
  echo IV_US=$((t1 - t0)); echo IV_BLOCK=$(sha256sum /tmp/block | cut -d' ' -f1);;
block)
  echo IV_BLOCK=$(block "$IV_IMAGE/$1" "$2");;
unity)
  written=$1 ws=$IV_WORKSPACE
  t0=$(now)
  printf 'm_EditorVersion: 6000.3.10f1\nm_EditorVersionWithRevision: 6000.3.10f1 (iv)\n' > /tmp/UnityTempFile
  rename=$(python3 -c 'import errno, os, sys
try:
    os.rename("/tmp/UnityTempFile", sys.argv[1]); print("ok")
except OSError as e:
    print(errno.errorcode.get(e.errno, e.errno))' "$ws/ProjectSettings/ProjectVersion.txt")
  [ "$rename" = ok ] || mv -f /tmp/UnityTempFile "$ws/ProjectSettings/ProjectVersion.txt"
  printf '{"dependencies":{}}\n' > "$ws/Packages/.packages-lock.json.tmp"
  python3 -c 'import os, sys; os.replace(sys.argv[1], sys.argv[2])' "$ws/Packages/.packages-lock.json.tmp" "$ws/Packages/packages-lock.json"
  metas=0
  while IFS= read -r -d '' meta; do printf 'iv-reimported: 1\n' >> "$meta"; metas=$((metas + 1)); done < <(find "$ws/Assets/" -type f -name '*.meta' -print0)
  mkdir "$ws/Assets/IVGenerated"
  for i in $(seq 1 100); do
    printf 'asset %s\n' "$i" > "$ws/Assets/IVGenerated/a$i.asset"
    printf 'fileFormatVersion: 2\nguid: %032x\n' "$i" > "$ws/Assets/IVGenerated/a$i.asset.meta"
  done
  victim=$(cd "$ws/Assets/" && find . -type f ! -name '*.meta' ! -path './IVGenerated/*' | sed 's|^\./||' | LC_ALL=C sort | grep -vxF "${written#Assets/}" | head -1)
  rm "$ws/Assets/$victim"; rm -f "$ws/Assets/$victim.meta"
  t1=$(now)
  echo IV_UNITY_US=$((t1 - t0)); echo IV_RENAME=$rename; echo IV_META_FILES=$metas; echo "IV_DELETED=Assets/$victim";;
verify)
  path=$1 idx=$2 blk=$3 deleted=$4
  test "$(block "$IV_IMAGE/$path" "$idx")" = "$blk"
  test "$(block "$IV_WORKSPACE/$path" "$idx")" = "$blk"
  test "$(block "$IV_PRISTINE/$path" "$idx")" != "$blk"
  grep -qF '(iv)' "$IV_IMAGE/ProjectSettings/ProjectVersion.txt"
  ! grep -qF '(iv)' "$IV_PRISTINE/ProjectSettings/ProjectVersion.txt"
  grep -qxF '{"dependencies":{}}' "$IV_IMAGE/Packages/packages-lock.json"
  test "$(ls "$IV_IMAGE/Assets/IVGenerated" | wc -l)" = 200
  test ! -e "$IV_PRISTINE/Assets/IVGenerated"
  test ! -e "$IV_IMAGE/$deleted"
  test -e "$IV_PRISTINE/$deleted"
  echo IV_VERIFIED=ok;;
esac
`

// imageVolumeWriteCadence records, over 60 s of an idle node, each second the
// state disk wrote at least 1000000 bytes and each btrfs transaction commit,
// in ms of CLOCK_BOOTTIME since the window started, with the writeback
// settings and the state disk's commit interval: what the quiesce gate waits
// through.
const imageVolumeWriteCadence = `
set -eu
dev=$(basename "$(readlink -f /dev/disk/by-id/virtio-lc-k0s-state)")
sectors() { set -- $(cat "/sys/block/$dev/stat"); echo "$7"; }
ms() { awk '{printf "%d", $1 * 1000}' /proc/uptime; }
echo "IV_DIRTY_WRITEBACK_CS=$(cat /proc/sys/vm/dirty_writeback_centisecs)"
echo "IV_DIRTY_EXPIRE_CS=$(cat /proc/sys/vm/dirty_expire_centisecs)"
echo "IV_COMMIT_OPTION=$(findmnt -n -o OPTIONS /var/lib/k0s | tr , '\n' | grep '^commit=' || echo none)"
T=/sys/kernel/tracing ev=/sys/kernel/tracing/events/btrfs/btrfs_transaction_commit traced=0
clock=$(sed -n 's/.*\[\(.*\)\].*/\1/p' "$T/trace_clock")
if [ -d "$ev" ]; then echo boot > "$T/trace_clock"; echo > "$T/trace"; echo 1 > "$ev/enable"; echo 1 > "$T/tracing_on"; traced=1; fi
start=$(ms) prev=$(sectors) bursts=
for i in $(seq 1 60); do
  sleep 1
  c=$(sectors); d=$(( (c - prev) * 512 )); prev=$c
  [ "$d" -lt 1000000 ] || bursts="$bursts$(( $(ms) - start )):$d;"
done
echo "IV_CADENCE_BURSTS=$bursts"
if [ "$traced" = 1 ]; then
  echo 0 > "$ev/enable"
  echo "IV_BTRFS_COMMITS_MS=$(sed -n 's/.* \([0-9][0-9]*\.[0-9]*\): btrfs_transaction_commit:.*/\1/p' "$T/trace" | awk -v s="$start" '{printf "%d;", $1 * 1000 - s}')"
  echo > "$T/trace"; echo "$clock" > "$T/trace_clock"
fi
`

// imageVolumeProductMedia mounts the offline media and checks the product inputs.
const imageVolumeProductMedia = `
set -eu
mkdir -p /mnt/qualification
mountpoint -q /mnt/qualification || mount -o ro /dev/disk/by-label/LCQUAL /mnt/qualification
cd /mnt/qualification
sha256sum --check --strict product-SHA256SUMS >&2
echo "IV_MEDIA=$(awk '{print $2}' product-SHA256SUMS | tr '\n' ' ')"
`

// imageVolumeProductStart applies a workload and times it to a rolled-out pod.
const imageVolumeProductStart = `
set -eu
manifest=$1 app=$2
t0=$(date +%s%N)
k0s kubectl apply -f "$manifest" >/dev/null
k0s kubectl rollout status "deployment/$app" --timeout=600s >/dev/null
t1=$(date +%s%N)
echo "IV_POD_START_US=$(( (t1 - t0) / 1000 ))"
`

// imageVolumeProductSettle waits until a workload's pod is ready or a
// container stops waiting to be created, then reports why.
const imageVolumeProductSettle = `
set -eu
app=$1 pod= ready= settled=
for i in $(seq 1 300); do
  pod=$(k0s kubectl get pods -l "app=$app" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
  if [ -n "$pod" ]; then
    ready=$(k0s kubectl get pod "$pod" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')
    if [ "$ready" = True ]; then settled=Ready; break; fi
    for r in $(k0s kubectl get pod "$pod" -o jsonpath='{range .status.containerStatuses[*]}{.state.waiting.reason}{" "}{end}'); do
      case $r in ContainerCreating|PodInitializing) ;; *) settled=$r;; esac
    done
    [ -z "$settled" ] || break
  fi
  sleep 2
done
echo "IV_SETTLED=${settled:-timeout}"
echo "IV_POD=$pod"
echo "IV_MESSAGE=$(k0s kubectl get pod "$pod" -o jsonpath='{range .status.containerStatuses[*]}{.name}: {.state.waiting.message}{" | "}{end}' | tr '\n' ' ')"
echo "IV_EVENTS=$(k0s kubectl get events --field-selector "involvedObject.name=$pod" -o jsonpath='{range .items[*]}{.reason}: {.message}{" | "}{end}' | tr '\n' ' ')"
echo "IV_DMESG=$(dmesg | grep -i overlay | tail -5 | tr '\n' ';')"
`

// imageVolumeProductSnapshots counts the node's snapshots and the bytes its
// content store and snapshots hold.
const imageVolumeProductSnapshots = `
set -eu
snapshotter=$1
ls=$(k0s ctr -n k8s.io snapshots --snapshotter "$snapshotter" ls | tail -n +2)
echo "IV_SNAPSHOTS=$(printf '%s\n' "$ls" | grep -c . || true)"
echo "IV_COMMITTED=$(printf '%s\n' "$ls" | awk '$NF == "Committed"' | wc -l)"
echo "IV_ACTIVE=$(printf '%s\n' "$ls" | awk '$NF == "Active"' | wc -l)"
echo "IV_VOLUME_SNAPSHOTS=$(printf '%s\n' "$ls" | awk '{print $1}' | grep -c '/volume-source-image$' || true)"
echo "IV_CONTENT_BYTES=$(du -sb /var/lib/k0s/containerd/io.containerd.content.v1.content | cut -f1)"
dir=/var/lib/k0s/containerd/io.containerd.snapshotter.v1.$snapshotter/snapshots
echo "IV_SNAPSHOT_DU_BYTES=$(du -sb "$dir" | cut -f1)"
if [ "$(findmnt -n -o FSTYPE /var/lib/k0s)" = btrfs ]; then
  set -- $(btrfs filesystem du -s --raw "$dir" | tail -1)
  echo "IV_SNAPSHOT_BTRFS_EXCLUSIVE=$2"; echo "IV_SNAPSHOT_BTRFS_SHARED=$3"
fi
echo "IV_USED=$(df -B1 --output=used /var/lib/k0s | tail -1 | tr -d ' ')"
`

func (l *imageVolumeLab) productExec(pod, container string, timeout time.Duration, args ...string) map[string]string {
	l.t.Helper()
	argv := []string{"exec", pod, "-c", container, "--", "env", "IV_IMAGE=/var/run/appmana/source-image", "IV_WORKSPACE=/workspace/source", "IV_PRISTINE=/pristine",
		"bash", "-c", imageVolumeProductOps, "iv"}
	return l.measurements(l.kubectl(timeout, append(argv, args...)...))
}

func (l *imageVolumeLab) productVolumeKeys() []string {
	l.t.Helper()
	out := l.must(l.linux, time.Minute, "k0s", "ctr", "-n", "k8s.io", "snapshots", "--snapshotter", l.backend.VolumeSnapshotter, "ls")
	var keys []string
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && strings.HasSuffix(f[0], "/volume-"+imageVolumeProductVolume) {
			keys = append(keys, f[0])
		}
	}
	return keys
}

// productImport imports one archive from the media, measured, and reports the
// snapshots it added. It returns the import error instead of failing.
func (l *imageVolumeLab) productImport(op, archive, image string, before map[string]string) (map[string]string, error) {
	ctr := []string{"k0s", "ctr", "-n", "k8s.io"}
	images := runtimeimages.Images{Command: ctr, Snapshotter: l.backend.VolumeSnapshotter, LocalImport: true}
	var importErr error
	r := l.linuxMeasured(func() map[string]string {
		ctx, cancel := context.WithTimeout(l.ctx, 30*time.Minute)
		defer cancel()
		t0 := time.Now()
		importErr = images.Import(ctx, l.linux.Commands(), []string{"/mnt/qualification/" + archive}, false)
		if importErr == nil {
			importErr = images.RequireReady(ctx, l.linux.Commands(), []string{image})
		}
		return map[string]string{"IV_IMPORT_US": strconv.FormatInt(time.Since(t0).Microseconds(), 10)}
	})
	after := l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter)
	extra := map[string]string{"IV_IMPORT_US": r.Values["IV_IMPORT_US"]}
	for k, v := range after {
		extra[k] = v
	}
	extra["IV_SNAPSHOTS_ADDED"] = strconv.FormatInt(atoi(l.t, after, "IV_SNAPSHOTS")-atoi(l.t, before, "IV_SNAPSHOTS"), 10)
	extra["IV_CONTENT_ADDED_BYTES"] = strconv.FormatInt(atoi(l.t, after, "IV_CONTENT_BYTES")-atoi(l.t, before, "IV_CONTENT_BYTES"), 10)
	if importErr != nil {
		extra["IV_ERROR"] = strings.Join(strings.Fields(importErr.Error()), " ")
	}
	l.report("linux", l.backend.String(), op, r, extra)
	return after, importErr
}

// productStart applies a product workload, measured to a rolled-out pod.
func (l *imageVolumeLab) productStart(op string, d *appsv1.Deployment) string {
	l.t.Helper()
	body, err := json.Marshal(d)
	if err != nil {
		l.t.Fatal(err)
	}
	manifest := "/var/lib/k0s/" + d.Name + ".json"
	if err := l.linux.Put(l.ctx, manifest, 0600, body); err != nil {
		l.t.Fatal(err)
	}
	r := l.linuxMeasured(func() map[string]string {
		return l.sh(11*time.Minute, imageVolumeProductStart, manifest, d.Name)
	})
	l.report("linux", l.backend.String(), op, r, l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter))
	l.t.Logf("IMAGE_VOLUME_RESULT os=linux backend=%s op=%s-time pod_start_us=%s", l.backend.String(), op, r.Values["IV_POD_START_US"])
	return l.readyPod(d.Name, "")
}

// productSettle applies a workload expected to fail and reports how it settles.
func (l *imageVolumeLab) productSettle(op string, d *appsv1.Deployment) {
	l.t.Helper()
	l.apply(d)
	l.report("linux", l.backend.String(), op, imageVolumeResult{}, l.sh(11*time.Minute, imageVolumeProductSettle, d.Name))
	l.kubectl(3*time.Minute, "delete", "deployment", d.Name, "--wait=true")
}

func (l *imageVolumeLab) productCase() {
	t := l.t
	backend := l.backend.String()
	t.Log(l.must(l.linux, time.Minute, "sh", "-c", "uname -r; findmnt -n -o SOURCE,FSTYPE,OPTIONS /var/lib/k0s"))
	l.report("linux", backend, "idle-write-cadence-60s", imageVolumeResult{}, l.sh(3*time.Minute, imageVolumeWriteCadence))
	l.report("linux", backend, "product-media", imageVolumeResult{}, l.sh(20*time.Minute, imageVolumeProductMedia))
	snapshots := l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter)
	l.report("linux", backend, "product-baseline", imageVolumeResult{}, snapshots)

	// The parent commit first: the child then reuses what the registry shares.
	child, parent := imageVolumeProductCommits[0], imageVolumeProductCommits[1]
	childImage := imageVolumeProductRepository + ":" + child + "-linux"
	parentImage := imageVolumeProductRepository + ":" + parent + "-linux"
	var err error
	if snapshots, err = l.productImport("import-"+parent[:7], "product-"+parent[:7]+".tar", parentImage, snapshots); err != nil {
		t.Fatalf("import %s: %v", parent[:7], err)
	}
	if snapshots, err = l.productImport("import-"+child[:7], "product-"+child[:7]+".tar", childImage, snapshots); err != nil {
		t.Fatalf("import %s: %v", child[:7], err)
	}
	_, perObjectErr := l.productImport("import-per-object-607-layers", "per-object-image.tar", imageVolumePerObjectImage, snapshots)

	pod := l.productStart("pod-start-"+child[:7], productDeployment(child[:7], childImage, false))
	key := l.one(l.productVolumeKeys(), "product source image snapshot")
	data := l.linuxDataPath(key)
	l.report("linux", backend, "product-mounted", imageVolumeResult{}, l.sh(time.Minute, imageVolumeLinuxSpace, data, l.backend.FS))

	materialized := l.linuxMeasured(func() map[string]string {
		out := l.kubectl(30*time.Minute, "exec", pod, "-c", "materialize", "--", "bash", "-ec", `
mkdir -p /var/run/appmana/git-mirror
git clone -q --mirror /media/product-holotable.bundle /var/run/appmana/git-mirror/repo.git
t0=${EPOCHREALTIME/./}
APPMANA_SOURCE_IMAGE=/var/run/appmana/source-image/. APPMANA_SOURCE_IMAGE_WRITABLE=true \
APPMANA_GIT_MIRROR_PATH=/var/run/appmana/git-mirror APPMANA_SOURCE_COMMIT=$1 APPMANA_SOURCE_ROOT=/var/run/appmana/source-root \
  sh /media/product-materialize-source.sh
t1=${EPOCHREALTIME/./}
echo "IV_MATERIALIZE_US=$((t1 - t0))"
echo "IV_HEAD=$(git --git-dir=/var/run/appmana/source-root/.git rev-parse HEAD)"
`, "materialize", child)
		if !strings.Contains(out, "Assembled "+child+" from the writable source image") {
			t.Fatalf("materialize-source: %s", out)
		}
		return l.measurements(out)
	})
	if materialized.Values["IV_HEAD"] != child {
		t.Fatalf("materialized HEAD %q", materialized.Values["IV_HEAD"])
	}
	l.report("linux", backend, "materialize-source-writable", materialized, materialized.Values)

	largest := l.productExec(pod, "build", time.Minute, "largest")
	path := largest["IV_PATH"]
	index := strconv.FormatInt(atoi(t, largest, "IV_SIZE")/4096/2, 10)
	var trace map[string]string
	first := l.linuxMeasured(func() map[string]string {
		l.sh(time.Minute, imageVolumeTraceStart)
		m := l.productExec(pod, "build", 10*time.Minute, "write", path, index)
		trace = l.sh(time.Minute, imageVolumeTraceStop)
		return m
	})
	trace["IV_FILE_BYTES"], trace["IV_FILE"] = largest["IV_SIZE"], path
	l.report("linux", backend, "first-write-4k-into-largest-lfs-asset", first, trace)
	l.report("linux", backend, "product-volume-space-after-first-write", imageVolumeResult{}, l.sh(time.Minute, imageVolumeLinuxSpace, data, l.backend.FS))
	if seen := l.productExec(pod, "materialize", time.Minute, "block", path, index); seen["IV_BLOCK"] != first.Block {
		t.Fatalf("materialize container sees block %s, build wrote %s", seen["IV_BLOCK"], first.Block)
	}

	unity := l.linuxMeasured(func() map[string]string { return l.productExec(pod, "build", 10*time.Minute, "unity", path) })
	if unity.Values["IV_RENAME"] != "EXDEV" {
		t.Fatalf("rename from the container's /tmp onto ProjectSettings: %s", unity.Values["IV_RENAME"])
	}
	l.report("linux", backend, "unity-writes-on-product-tree", unity, unity.Values)
	deleted := unity.Values["IV_DELETED"]
	l.productExec(pod, "build", 5*time.Minute, "verify", path, index, first.Block, deleted)
	l.report("linux", backend, "product-volume-space-after-unity-writes", imageVolumeResult{}, l.sh(5*time.Minute, imageVolumeLinuxSpace, data, l.backend.FS))

	l.productStart("pod-start-"+parent[:7]+"-beside-"+child[:7], productDeployment(parent[:7], parentImage, false))
	if keys := l.productVolumeKeys(); len(keys) != 2 {
		t.Fatalf("two product pods hold source image snapshots %v", keys)
	}

	containerID := strings.TrimSpace(l.kubectl(time.Minute, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="build")].containerID}`))
	l.must(l.linux, time.Minute, "k0s", "ctr", "-n", "k8s.io", "task", "kill", "-s", "SIGKILL", strings.TrimPrefix(containerID, "containerd://"))
	restarted := l.sh(5*time.Minute, `
set -eu
pod=$1
for i in $(seq 1 150); do
  n=$(k0s kubectl get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="build")].restartCount}')
  r=$(k0s kubectl get pod "$pod" -o jsonpath='{.status.containerStatuses[?(@.name=="build")].ready}')
  if [ "$n" -ge 1 ] && [ "$r" = true ]; then echo "IV_RESTARTS=$n"; exit 0; fi
  sleep 2
done
echo "build container did not restart" >&2; exit 1
`, pod)
	restarted["IV_VERIFIED"] = l.productExec(pod, "build", 5*time.Minute, "verify", path, index, first.Block, deleted)["IV_VERIFIED"]
	if keys := l.productVolumeKeys(); len(keys) != 2 || !contains(keys, key) {
		t.Fatalf("after the container restart: source image snapshots %v (was %s)", keys, key)
	}
	l.report("linux", backend, "container-restart", imageVolumeResult{}, restarted)

	if perObjectErr == nil {
		l.productSettle("per-object-607-layers-read-only", productDeployment("per-object-ro", imageVolumePerObjectImage, true))
		l.productSettle("per-object-607-layers-writable", productDeployment("per-object-rw", imageVolumePerObjectImage, false))
	}

	bootID := strings.TrimSpace(l.must(l.linux, 10*time.Second, "cat", "/proc/sys/kernel/random/boot_id"))
	buildBefore := strings.TrimSpace(l.kubectl(time.Minute, "get", "pod", pod, "-o", `jsonpath={.status.containerStatuses[?(@.name=="build")].containerID}`))
	t0 := time.Now()
	if err := l.linux.Restart(l.ctx); err != nil {
		t.Fatalf("restart linux: %v", err)
	}
	// Back once the API reports the node Ready from its new boot.
	for {
		r, err := l.try(l.linux, 20*time.Second, "sh", "-c", `b=$(cat /proc/sys/kernel/random/boot_id); test "$b" != "$1" &&
test "$(k0s kubectl --request-timeout=10s get node linux -o jsonpath='{.status.nodeInfo.bootID}')" = "$b" &&
test "$(k0s kubectl --request-timeout=10s get node linux -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = True`, "booted", bootID)
		if err == nil && r.ExitCode == 0 {
			break
		}
		if time.Since(t0) > 15*time.Minute {
			t.Fatal("linux did not come back Ready from the restart")
		}
		time.Sleep(5 * time.Second)
	}
	after := l.readyPod("iv-product-"+child[:7], "")
	if after == pod {
		l.sh(10*time.Minute, `
set -eu
for i in $(seq 1 300); do
  id=$(k0s kubectl get pod "$1" -o jsonpath='{.status.containerStatuses[?(@.name=="build")].containerID}')
  r=$(k0s kubectl get pod "$1" -o jsonpath='{.status.containerStatuses[?(@.name=="build")].ready}')
  if [ -n "$id" ] && [ "$id" != "$2" ] && [ "$r" = true ]; then echo IV_BUILD_RESTARTED=1; exit 0; fi
  sleep 2
done
echo "build container did not start again after the node restart" >&2; exit 1
`, pod, buildBefore)
	}
	rebooted := map[string]string{"IV_BOOT_TO_READY_US": strconv.FormatInt(time.Since(t0).Microseconds(), 10), "IV_SAME_POD": strconv.FormatBool(after == pod)}
	l.readyPod("iv-product-"+parent[:7], "")
	keys := l.productVolumeKeys()
	rebooted["IV_VOLUME_KEYS"] = strings.Join(keys, ";")
	rebooted["IV_KEPT_SNAPSHOT"] = strconv.FormatBool(contains(keys, key))
	verify := l.exec(l.linux, 5*time.Minute, "k0s", "kubectl", "exec", after, "-c", "build", "--", "env", "IV_IMAGE=/var/run/appmana/source-image", "IV_WORKSPACE=/workspace/source", "IV_PRISTINE=/pristine",
		"bash", "-c", imageVolumeProductOps, "iv", "verify", path, index, first.Block, deleted)
	rebooted["IV_WRITES_KEPT"] = strconv.FormatBool(verify.ExitCode == 0)
	for k, v := range l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter) {
		rebooted[k] = v
	}
	// A restarted node runs each pod in a new sandbox with a fresh writable
	// snapshot; the old sandbox's snapshot stays until the kubelet removes
	// that sandbox. Deleting the pods must remove every one of them.
	l.report("linux", backend, "node-restart", imageVolumeResult{}, rebooted)

	teardown := l.linuxMeasured(func() map[string]string {
		return l.sh(11*time.Minute, `
set -eu
t0=$(date +%s%N)
k0s kubectl delete deployment "$1" "$2" --wait=true >/dev/null
while k0s ctr -n k8s.io snapshots --snapshotter "$3" ls | awk '{print $1}' | grep -q '/volume-source-image$'; do
  if [ $(( $(date +%s%N) - t0 )) -ge 600000000000 ]; then
    echo "source image snapshots left 10 min after their pods were deleted:" >&2
    k0s ctr -n k8s.io snapshots --snapshotter "$3" ls | grep '/volume-source-image$' >&2
    exit 1
  fi
  sleep 0.2
done
t1=$(date +%s%N)
echo "IV_SNAPSHOTS_REMOVED_US=$(( (t1 - t0) / 1000 ))"
`, "iv-product-"+child[:7], "iv-product-"+parent[:7], l.backend.VolumeSnapshotter)
	})
	l.report("linux", backend, "product-teardown", teardown, l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter))
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

package main

import (
	"context"
	"strconv"
	"strings"
	"time"

	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
	appsv1 "k8s.io/api/apps/v1"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The delta case imports source images the registry's delta scheme built
// (forks-estranged-lfs OciSourceService, MaxDeltaDepth 32): a commit whose
// first parent has an image is the parent's layers plus one layer of its
// changes, with whiteouts for deleted paths and opaque markers for replaced
// directories. The offline media carries one archive per commit holding only
// the blobs that commit added, in registration order, and listed in
// delta-images.txt as "<archive> <image>":
//   - whiteout-000/001: a fixture whose second commit deletes a file, deletes
//     a directory, replaces a directory (opaque), turns a file into a
//     directory and a directory into a file;
//   - delta-000..120: the last 120 first-parent commits of games-minigolf
//     feature/hybrid-dots-and-ordered-courses, then the experiment/
//     authored-rail-exits tip, which forks from delta-114.
// <prefix>-expected-NNN.txt lists "<sha256>  <path>" for every file of the
// commits the case mounts.

const imageVolumeDeltaVolume = "source-image"

// deltaDeployment mounts one source image at /src, writable unless readOnly,
// and again read-only at /pristine.
func deltaDeployment(name, image string, readOnly bool) *appsv1.Deployment {
	replicas, grace := int32(1), int64(1)
	directory := v1.HostPathDirectory
	labels := map[string]string{"app": name}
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
						volume(imageVolumeDeltaVolume), volume("pristine"),
						{Name: "media", VolumeSource: v1.VolumeSource{HostPath: &v1.HostPathVolumeSource{Path: "/mnt/qualification", Type: &directory}}},
					},
					Containers: []v1.Container{{
						Name: "build", Image: upgradeLinuxImage, ImagePullPolicy: v1.PullNever, Command: []string{"sh", "-c", "exec sleep infinity"},
						VolumeMounts: []v1.VolumeMount{
							{Name: imageVolumeDeltaVolume, MountPath: "/src", ReadOnly: readOnly},
							{Name: "pristine", MountPath: "/pristine", ReadOnly: true},
							{Name: "media", MountPath: "/media", ReadOnly: true},
						},
					}},
				},
			},
		},
	}
}

// imageVolumeDeltaOps runs in a delta pod. tree compares the files and
// directories under a root with an expected listing; writes and written
// change the whiteout fixture's second commit through overlay copy-up and
// check the result.
const imageVolumeDeltaOps = `
set -eu
op=$1; shift
case $op in
tree)
  python3 -c 'import hashlib, os, sys
root, expected = sys.argv[1], sys.argv[2]
want = {}
for line in open(expected, encoding="utf-8"):
    if line.strip():
        digest, path = line.rstrip("\n").split("  ", 1)
        want[path] = digest
dirs = {os.path.dirname(p) for p in want}
for d in list(dirs):
    while d:
        d = os.path.dirname(d); dirs.add(d)
dirs.discard("")
have, have_dirs = {}, set()
for d, subdirs, files in os.walk(root):
    rel = os.path.relpath(d, root)
    if rel != ".": have_dirs.add(rel)
    for f in files:
        p = os.path.join(d, f)
        h = hashlib.sha256()
        with open(p, "rb") as x:
            for b in iter(lambda: x.read(1 << 20), b""): h.update(b)
        have[os.path.relpath(p, root)] = h.hexdigest()
diff = sorted("-" + p for p in want if p not in have) + sorted("+" + p for p in have if p not in want) + \
    sorted("~" + p for p in want if p in have and have[p] != want[p]) + \
    sorted("-" + d + "/" for d in dirs - have_dirs) + sorted("+" + d + "/" for d in have_dirs - dirs)
print("IV_TREE=" + ("match" if not diff else "differs:" + ";".join(diff[:20])))
print("IV_FILES=%d" % len(have))
print("IV_DIRS=%d" % len(have_dirs))' "$1" "$2";;
writes)
  cd "$1"
  test ! -e keep/del.txt; echo recreated > keep/del.txt
  test ! -e Old; mkdir Old; echo new > Old/x.txt; test ! -e Old/Deep
  chmod 0700 Gen
  test "$(ls Gen | tr '\n' ' ')" = "1.bin 3.bin "
  rm Gen/3.bin; test "$(ls Gen)" = 1.bin
  rm -rf Gen; mkdir Gen; test -z "$(ls -A Gen)"; echo hi > Gen/2.bin
  test -f dir2file; rm dir2file; mkdir dir2file; test -z "$(ls -A dir2file)"
  test -d swap; rm -rf swap; echo f > swap
  rm keep/a.txt
  echo IV_WRITES=ok;;
written)
  cd "$1"
  test "$(find . | LC_ALL=C sort | tr '\n' ' ')" = ". ./Gen ./Gen/2.bin ./Old ./Old/x.txt ./dir2file ./keep ./keep/del.txt ./swap "
  test "$(cat keep/del.txt)" = recreated; test "$(cat Gen/2.bin)" = hi; test "$(cat swap)" = f; test "$(cat Old/x.txt)" = new
  echo IV_WRITTEN=ok;;
esac
`

// imageVolumeDeltaMounts reports, for each overlay mount of an image
// volume on the node, its lower layer count and option bytes.
const imageVolumeDeltaMounts = `
set -eu
awk 'BEGIN { printf "IV_MOUNTS=" }
$0 ~ /image-volumes/ && / - overlay / {
  found = 1
  n = split($0, f, " - overlay ")
  split(f[2], g, " "); opts = g[2]
  lowers = 0
  if (match(opts, /lowerdir=[^,]*/)) lowers = split(substr(opts, RSTART + 9, RLENGTH - 9), l, ":")
  printf "%d:%d;", lowers, length(opts)
}
END { print (found ? "" : "none") }' "${1:-/proc/self/mountinfo}"
`

func (l *imageVolumeLab) deltaExec(pod string, timeout time.Duration, args ...string) map[string]string {
	l.t.Helper()
	return l.measurements(l.kubectl(timeout, append([]string{"exec", pod, "-c", "build", "--", "bash", "-c", imageVolumeDeltaOps, "iv"}, args...)...))
}

// deltaImport imports one archive without waiting for a quiet disk, and
// reports the time, the device bytes written through a sync, and the
// snapshots and content the node holds afterwards.
func (l *imageVolumeLab) deltaImport(op, archive, image string, before map[string]string) map[string]string {
	t := l.t
	images := runtimeimages.Images{Command: []string{"k0s", "ctr", "-n", "k8s.io"}, Snapshotter: l.backend.VolumeSnapshotter, LocalImport: true}
	sample := l.sh(time.Minute, imageVolumeLinuxSample)
	ctx, cancel := context.WithTimeout(l.ctx, 30*time.Minute)
	defer cancel()
	t0 := time.Now()
	err := images.Import(ctx, l.linux.Commands(), []string{"/mnt/qualification/" + archive}, false)
	if err == nil {
		err = images.RequireReady(ctx, l.linux.Commands(), []string{image})
	}
	importUS := time.Since(t0).Microseconds()
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	sync := l.sh(5*time.Minute, imageVolumeLinuxSync)
	after := l.sh(time.Minute, imageVolumeLinuxSample)
	snapshots := l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter)
	extra := map[string]string{"IV_IMPORT_US": strconv.FormatInt(importUS, 10)}
	for k, v := range snapshots {
		extra[k] = v
	}
	extra["IV_SNAPSHOTS_ADDED"] = strconv.FormatInt(atoi(t, snapshots, "IV_SNAPSHOTS")-atoi(t, before, "IV_SNAPSHOTS"), 10)
	extra["IV_CONTENT_ADDED_BYTES"] = strconv.FormatInt(atoi(t, snapshots, "IV_CONTENT_BYTES")-atoi(t, before, "IV_CONTENT_BYTES"), 10)
	extra["IV_SNAPSHOT_DU_ADDED_BYTES"] = strconv.FormatInt(atoi(t, snapshots, "IV_SNAPSHOT_DU_BYTES")-atoi(t, before, "IV_SNAPSHOT_DU_BYTES"), 10)
	l.report("linux", l.backend.String(), op, imageVolumeResult{SyncUS: atoi(t, sync, "IV_SYNC_US"),
		WrittenBytes: (atoi(t, after, "IV_SECTORS") - atoi(t, sample, "IV_SECTORS")) * 512,
		UsedDelta:    atoi(t, after, "IV_USED") - atoi(t, sample, "IV_USED")}, extra)
	return snapshots
}

// deltaMount starts a pod on one image and checks /src and /pristine against
// the commit's expected tree.
func (l *imageVolumeLab) deltaMount(op, name, image, expected string, readOnly bool) string {
	t := l.t
	pod := l.productStart(op, deltaDeployment(name, image, readOnly))
	m := l.deltaExec(pod, 10*time.Minute, "tree", "/src", "/media/"+expected)
	for k, v := range l.deltaExec(pod, 10*time.Minute, "tree", "/pristine", "/media/"+expected) {
		m["IV_PRISTINE_"+strings.TrimPrefix(k, "IV_")] = v
	}
	for k, v := range l.sh(time.Minute, imageVolumeDeltaMounts) {
		m[k] = v
	}
	l.report("linux", l.backend.String(), op+"-tree", imageVolumeResult{}, m)
	if m["IV_TREE"] != "match" || m["IV_PRISTINE_TREE"] != "match" {
		t.Fatalf("%s: the mounted tree is not the commit's: %v", op, m)
	}
	return pod
}

func (l *imageVolumeLab) deltaDelete(name string) {
	l.kubectl(3*time.Minute, "delete", "deployment", name, "--wait=true")
	l.kubectl(3*time.Minute, "wait", "--for=delete", "pod", "-l", "app="+name, "--timeout=150s")
}

func (l *imageVolumeLab) deltaCase() {
	t := l.t
	backend := l.backend.String()
	l.report("linux", backend, "delta-media", imageVolumeResult{}, l.sh(20*time.Minute, strings.ReplaceAll(imageVolumeProductMedia, "product-SHA256SUMS", "delta-SHA256SUMS")))
	var archives, images []string
	for _, line := range strings.Split(strings.TrimSpace(l.must(l.linux, time.Minute, "cat", "/mnt/qualification/delta-images.txt")), "\n") {
		f := strings.Fields(line)
		archives, images = append(archives, f[0]), append(images, f[1])
	}
	image := func(archive string) string {
		for i, a := range archives {
			if a == archive {
				return images[i]
			}
		}
		t.Fatalf("delta-images.txt lists no %s", archive)
		return ""
	}
	snapshots := l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter)

	// Whiteouts and opaque directories stay in effect read-only, writable, through copy-up and a container restart.
	for _, archive := range []string{"whiteout-000.tar", "whiteout-001.tar"} {
		snapshots = l.deltaImport("import-"+strings.TrimSuffix(archive, ".tar"), archive, image(archive), snapshots)
	}
	whiteout := image("whiteout-001.tar")
	l.deltaMount("whiteout-read-only", "iv-delta-whiteout-ro", whiteout, "whiteout-expected-001.txt", true)
	l.deltaDelete("iv-delta-whiteout-ro")
	pod := l.deltaMount("whiteout-writable", "iv-delta-whiteout", whiteout, "whiteout-expected-001.txt", false)
	writes := l.deltaExec(pod, 5*time.Minute, "writes", "/src")
	for k, v := range l.deltaExec(pod, 5*time.Minute, "written", "/src") {
		writes[k] = v
	}
	for k, v := range l.deltaExec(pod, 5*time.Minute, "tree", "/pristine", "/media/whiteout-expected-001.txt") {
		writes["IV_PRISTINE_"+strings.TrimPrefix(k, "IV_")] = v
	}
	l.report("linux", backend, "whiteout-writes", imageVolumeResult{}, writes)
	if writes["IV_WRITES"] != "ok" || writes["IV_WRITTEN"] != "ok" || writes["IV_PRISTINE_TREE"] != "match" {
		t.Fatalf("whiteout writes: %v", writes)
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
	restarted["IV_WRITTEN"] = l.deltaExec(pod, 5*time.Minute, "written", "/src")["IV_WRITTEN"]
	l.report("linux", backend, "whiteout-container-restart", imageVolumeResult{}, restarted)
	if restarted["IV_WRITTEN"] != "ok" {
		t.Fatalf("after the container restart: %v", restarted)
	}
	l.deltaDelete("iv-delta-whiteout")

	// Each commit after the one before it, as a builder that ran the earlier commits holds them.
	quiesced := map[string]bool{"delta-000.tar": true, "delta-001.tar": true, "delta-033.tar": true, "delta-120.tar": true}
	for _, archive := range archives {
		if !strings.HasPrefix(archive, "delta-") {
			continue
		}
		op := "import-" + strings.TrimSuffix(archive, ".tar")
		if quiesced[archive] {
			var err error
			if snapshots, err = l.productImport(op+"-quiesced", archive, image(archive), snapshots); err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			continue
		}
		snapshots = l.deltaImport(op, archive, image(archive), snapshots)
	}

	// The deepest chain (64 base layers and 32 deltas), the rebake after it,
	// the main tip and the branch tip mount as their commits' trees.
	for _, n := range []string{"032", "033", "119", "120"} {
		name := "iv-delta-" + n
		l.deltaMount("delta-"+n+"-writable", name, image("delta-"+n+".tar"), "delta-expected-"+n+".txt", false)
		l.deltaDelete(name)
	}
	if keys := l.productVolumeKeys(); len(keys) != 0 {
		t.Fatalf("deleted delta pods left source image snapshots %v", keys)
	}
	t.Logf("IMAGE_VOLUME_RESULT os=linux backend=%s op=delta-done images=%d", backend, len(images))
}

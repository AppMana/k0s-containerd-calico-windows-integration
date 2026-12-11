package main

import (
	"strconv"
	"strings"
	"time"
)

// The clone case imports the same commits twice, as the registry's legacy
// layer tars and as its aligned ones (forks-estranged-lfs OciTarFormat), and
// measures what the node stores for each. In an aligned layer every regular
// file of at least 4096 bytes starts its data on a 4096-byte boundary, so the
// containerd applier clones those blocks from the content store blob into the
// snapshot instead of writing them again. The offline media carries
// clone-images.txt, "<archive> <image>" in import order, and for each series
// <series>-000 (a 64-layer bake), 001..004 (one-layer deltas) and 005 (a
// rebake of a later commit, with no parent), each archive holding only the
// blobs that commit added, and <series>-expected-NNN.txt for 000, 004 and 005.
// Both series name their images alike; the legacy images are removed and
// collected before the aligned ones are imported.

// imageVolumeCloneStore reports what the node's content store and snapshots
// hold and how much of the snapshots shares extents with other files.
const imageVolumeCloneStore = `
set -eu
root=/var/lib/k0s/containerd
dir=$root/io.containerd.snapshotter.v1.$1/snapshots
echo "IV_SNAPSHOTS=$(k0s ctr -n k8s.io snapshots --snapshotter "$1" ls | tail -n +2 | grep -c . || true)"
echo "IV_CONTENT_BYTES=$(du -sb "$root/io.containerd.content.v1.content" | cut -f1)"
echo "IV_SNAPSHOT_DU_BYTES=$(du -sb "$dir" | cut -f1)"
echo "IV_SNAPSHOT_SHARED_BYTES=$(find "$dir" -type f -size +0 -print0 | xargs -0r filefrag -v -b4096 2>/dev/null | awk -F: '$1 ~ /^ *[0-9]+$/ && NF >= 5 && $NF ~ /shared/ {s += $4} END {printf "%d", s * 4096}')"
if [ "$(findmnt -n -o FSTYPE /var/lib/k0s)" = btrfs ]; then
  set -- $(btrfs filesystem du -s --raw "$root" | tail -1)
  echo "IV_STORE_BTRFS_TOTAL=$1"; echo "IV_STORE_BTRFS_EXCLUSIVE=$2"; echo "IV_STORE_BTRFS_SHARED=$3"
fi
echo "IV_USED=$(df -B1 --output=used /var/lib/k0s | tail -1 | tr -d ' ')"
`

// imageVolumeCloneBlobs reads every layer blob of an image through the
// containerd content API, the reads Spegel serves peers from, and checks each
// against its digest.
const imageVolumeCloneBlobs = `
set -eu
image=$1
manifest=$(k0s ctr -n k8s.io images ls name=="$image" | awk 'NR == 2 {print $3}')
layers=$(k0s ctr -n k8s.io content get "$manifest" | sed 's/.*"layers"://' | grep -o 'sha256:[0-9a-f]\{64\}' | tr '\n' ' ')
n=0 bad=
for d in $layers; do
  got=sha256:$(k0s ctr -n k8s.io content get "$d" | sha256sum | cut -d' ' -f1)
  [ "$got" = "$d" ] || bad="$bad $d"
  n=$((n + 1))
done
echo "IV_BLOBS_READ=$n"
echo "IV_BLOBS_BAD=${bad:-none}"
echo "IV_LAYERS=$layers"
`

// imageVolumeCloneCollect removes content blobs and waits until the content
// store no longer lists them and their files are gone.
const imageVolumeCloneCollect = `
set -eu
blobs=/var/lib/k0s/containerd/io.containerd.content.v1.content/blobs/sha256
k0s ctr -n k8s.io content rm "$@" >/dev/null
for i in $(seq 1 150); do
  left=0
  for d in "$@"; do
    if k0s ctr -n k8s.io content ls -q | grep -qx "$d" || [ -e "$blobs/${d#sha256:}" ]; then left=$((left + 1)); fi
  done
  [ "$left" -ne 0 ] || break
  sleep 2
done
echo "IV_BLOBS_LEFT=$left"
sync; echo 3 > /proc/sys/vm/drop_caches
`

// imageVolumeCloneImagesRemove removes images, with the name@digest and
// config ID records the CRI plugin adds for them, and waits until garbage
// collection removes snapshot keys created during the series.
const imageVolumeCloneImagesRemove = `
set -eu
snapshotter=$1 baseline=$2; shift 2
all=$(k0s ctr -n k8s.io images ls | tail -n +2)
digests=$(for name in "$@"; do printf '%s\n' "$all" | awk -v n="$name" '$1 == n {print $3}'; done | sort -u)
refs=$(printf '%s\n' "$all" | awk -v d="$(echo $digests)" 'BEGIN {split(d, a, " "); for (i in a) want[a[i]] = 1} want[$3] {print $1}' | sort -u)
newrefs=$(printf '%s\n' "$refs" | comm -23 - "$baseline/images")
test -n "$newrefs"
k0s ctr -n k8s.io images rm --sync $newrefs >/dev/null
echo "IV_REFS_REMOVED=$(echo $newrefs | wc -w)"
for i in $(seq 1 150); do
  k0s ctr -n k8s.io snapshots --snapshotter "$snapshotter" ls > "$baseline/current"
  awk 'NR > 1 {print $1}' "$baseline/current" | sort -u > "$baseline/keys"
  left=$(comm -13 "$baseline/snapshots" "$baseline/keys")
  [ -n "$left" ] || break
  sleep 2
done
echo "IV_NEW_SNAPSHOTS=$(echo $left)"
rm -rf "$baseline"
`

// imageVolumeCloneCopyUp overwrites the first block of the largest file under
// /src and checks that /src changed and /pristine did not.
const imageVolumeCloneCopyUp = `
set -eu
python3 -c 'import hashlib, os
files = [os.path.join(d, f) for d, _, fs in os.walk("/pristine") for f in fs]
largest = os.path.relpath(max(files, key=os.path.getsize), "/pristine")
src, pristine = os.path.join("/src", largest), os.path.join("/pristine", largest)
def digest(p):
    h = hashlib.sha256()
    with open(p, "rb") as x:
        for b in iter(lambda: x.read(1 << 20), b""): h.update(b)
    return h.hexdigest()
before = digest(pristine)
block = os.urandom(4096)
with open(src, "r+b") as x:
    x.write(block); x.flush(); os.fsync(x.fileno())
with open(src, "rb") as a, open(pristine, "rb") as b:
    head_ok = a.read(4096) == block
    b.seek(4096)
    rest_ok = all(x == y for x, y in zip(iter(lambda: a.read(1 << 20), b""), iter(lambda: b.read(1 << 20), b"")))
print("IV_COPY_UP_FILE=" + largest)
print("IV_COPY_UP_BYTES=%d" % os.path.getsize(src))
ok = head_ok and rest_ok and digest(pristine) == before and os.path.getsize(src) == os.path.getsize(pristine)
print("IV_COPY_UP=" + ("ok" if ok else "differs"))'
`

func (l *imageVolumeLab) cloneStore(op string, before map[string]string) map[string]string {
	t := l.t
	m := l.sh(10*time.Minute, imageVolumeCloneStore, l.backend.VolumeSnapshotter)
	if before != nil {
		for _, k := range []string{"IV_CONTENT_BYTES", "IV_SNAPSHOT_DU_BYTES", "IV_SNAPSHOT_SHARED_BYTES", "IV_USED"} {
			m[strings.TrimSuffix(k, "_BYTES")+"_ADDED_BYTES"] = strconv.FormatInt(atoi(t, m, k)-atoi(t, before, k), 10)
		}
	}
	l.report("linux", l.backend.String(), op+"-store", imageVolumeResult{}, m)
	return m
}

func (l *imageVolumeLab) cloneCase() {
	t := l.t
	backend := l.backend.String()
	t.Log(l.must(l.linux, time.Minute, "sh", "-c", "uname -r; findmnt -n -o SOURCE,FSTYPE,OPTIONS /var/lib/k0s"))
	l.report("linux", backend, "clone-media", imageVolumeResult{}, l.sh(20*time.Minute, strings.ReplaceAll(imageVolumeProductMedia, "product-SHA256SUMS", "clone-SHA256SUMS")))
	images := map[string]string{}
	var order []string
	for _, line := range strings.Split(strings.TrimSpace(l.must(l.linux, time.Minute, "cat", "/mnt/qualification/clone-images.txt")), "\n") {
		f := strings.Fields(line)
		images[f[0]] = f[1]
		order = append(order, f[0])
	}
	baseline := l.cloneStore("clone-baseline", nil)

	for _, series := range []string{"legacy", "clone"} {
		keys := strings.TrimSpace(l.must(l.linux, time.Minute, "sh", "-ec", `
dir=$(mktemp -d)
k0s ctr -n k8s.io snapshots --snapshotter "$1" ls > "$dir/current"
awk 'NR > 1 {print $1}' "$dir/current" | sort -u > "$dir/snapshots"
k0s ctr -n k8s.io images ls -q > "$dir/current"
sort -u "$dir/current" > "$dir/images"
echo "$dir"`, "sh", l.backend.VolumeSnapshotter))
		before := l.cloneStore(series+"-start", nil)
		snapshots := l.sh(5*time.Minute, imageVolumeProductSnapshots, l.backend.VolumeSnapshotter)
		for _, archive := range order {
			if !strings.HasPrefix(archive, series+"-") {
				continue
			}
			op := "import-" + strings.TrimSuffix(archive, ".tar")
			var err error
			if snapshots, err = l.productImport(op, archive, images[archive], snapshots); err != nil {
				t.Fatalf("%s: %v", op, err)
			}
			before = l.cloneStore(op, before)
		}
		total := l.cloneStore(series+"-total", baseline)

		// The thin delta and the rebake mount as their commits' trees, read-only and writable.
		thin, rebake := images[series+"-004.tar"], images[series+"-005.tar"]
		l.deltaMount(series+"-004-read-only", "iv-clone-004", thin, series+"-expected-004.txt", true)
		l.deltaDelete("iv-clone-004")
		pod := l.deltaMount(series+"-005-writable", "iv-clone-005", rebake, series+"-expected-005.txt", false)

		if series == "clone" {
			// The cloned snapshot keeps the blob servable, takes copy-up on top,
			// and keeps its files when the blobs are collected.
			blobs := l.sh(10*time.Minute, imageVolumeCloneBlobs, rebake)
			l.report("linux", backend, "clone-blobs-served", imageVolumeResult{}, blobs)
			if blobs["IV_BLOBS_BAD"] != "none" || atoi(t, blobs, "IV_BLOBS_READ") != 64 {
				t.Fatalf("the content store does not serve the cloned layers: %v", blobs)
			}
			copyUp := l.measurements(l.kubectl(5*time.Minute, "exec", pod, "-c", "build", "--", "bash", "-c", imageVolumeCloneCopyUp))
			l.report("linux", backend, "clone-copy-up", imageVolumeResult{}, copyUp)
			if copyUp["IV_COPY_UP"] != "ok" {
				t.Fatalf("copy-up over a cloned file: %v", copyUp)
			}
			collected := l.sh(10*time.Minute, imageVolumeCloneCollect, strings.Fields(blobs["IV_LAYERS"])...)
			for k, v := range l.deltaExec(pod, 10*time.Minute, "tree", "/pristine", "/media/clone-expected-005.txt") {
				collected["IV_PRISTINE_"+strings.TrimPrefix(k, "IV_")] = v
			}
			for k, v := range l.cloneStore("clone-collected", baseline) {
				collected[k] = v
			}
			l.report("linux", backend, "clone-blobs-collected", imageVolumeResult{}, collected)
			if collected["IV_BLOBS_LEFT"] != "0" || collected["IV_PRISTINE_TREE"] != "match" {
				t.Fatalf("after collecting the blobs the snapshot is not the commit's tree: %v", collected)
			}
		}
		l.deltaDelete("iv-clone-005")
		t.Logf("IMAGE_VOLUME_RESULT os=linux backend=%s op=%s-total content_added=%s snapshot_du_added=%s snapshot_shared_added=%s used_added=%s",
			backend, series, total["IV_CONTENT_ADDED_BYTES"], total["IV_SNAPSHOT_DU_ADDED_BYTES"], total["IV_SNAPSHOT_SHARED_ADDED_BYTES"], total["IV_USED_ADDED_BYTES"])

		var names []string
		seen := map[string]bool{}
		for _, archive := range order {
			if strings.HasPrefix(archive, series+"-") && !seen[images[archive]] {
				seen[images[archive]] = true
				names = append(names, images[archive])
			}
		}
		removed := l.sh(10*time.Minute, imageVolumeCloneImagesRemove, append([]string{l.backend.VolumeSnapshotter, keys}, names...)...)
		l.report("linux", backend, series+"-removed", imageVolumeResult{}, removed)
		if removed["IV_NEW_SNAPSHOTS"] != "" {
			t.Fatalf("removing the %s images left snapshots: %v", series, removed)
		}
	}
	t.Logf("IMAGE_VOLUME_RESULT os=linux backend=%s op=clone-done", backend)
}

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	runtimeimages "github.com/appmana/labcontainers/pkg/containerd"
)

// linuxStateBackend is the filesystem of the Linux controller's k0s state disk
// and the snapshotter its containerd unpacks images and image volumes with.
type linuxStateBackend struct {
	FS, Snapshotter, VolumeSnapshotter string
}

func readLinuxStateBackend(getenv func(string) string) (linuxStateBackend, error) {
	b := linuxStateBackend{FS: getenv("LABCONTAINERS_K0S_STATE_FS"), Snapshotter: getenv("LABCONTAINERS_K0S_SNAPSHOTTER")}
	if b.FS == "" {
		b.FS = "ext4"
	}
	if b.Snapshotter == "" {
		b.Snapshotter = "overlayfs"
	}
	switch b.FS {
	case "ext4", "xfs", "btrfs":
	default:
		return b, fmt.Errorf("unsupported k0s state filesystem %q", b.FS)
	}
	switch b.Snapshotter {
	case "overlayfs":
	case "btrfs":
		if b.FS != "btrfs" {
			return b, fmt.Errorf("the btrfs snapshotter needs a btrfs state filesystem, not %s", b.FS)
		}
	default:
		return b, fmt.Errorf("unsupported snapshotter %q", b.Snapshotter)
	}
	b.VolumeSnapshotter = getenv("LABCONTAINERS_IMAGE_VOLUME_SNAPSHOTTER")
	if b.VolumeSnapshotter == "" {
		b.VolumeSnapshotter = b.Snapshotter
	}
	if b.VolumeSnapshotter != b.Snapshotter && (b.VolumeSnapshotter != "btrfs" || b.FS != "btrfs") {
		return b, fmt.Errorf("unsupported image volume snapshotter %q on %s", b.VolumeSnapshotter, b.FS)
	}
	return b, nil
}

func (b linuxStateBackend) String() string {
	if b.VolumeSnapshotter != b.Snapshotter {
		return b.FS + "/" + b.Snapshotter + "+volumes=" + b.VolumeSnapshotter
	}
	return b.FS + "/" + b.Snapshotter
}

// containerdDropIn is the k0s containerd.d configuration selecting a
// snapshotter other than the default overlayfs for CRI images.
func (b linuxStateBackend) containerdDropIn() []byte {
	if b.VolumeSnapshotter != b.Snapshotter {
		return []byte(fmt.Sprintf(`version = 3
[plugins.'io.containerd.cri.v1.images']
  snapshotter = '%s'
  image_volume_snapshotter = '%s'
[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
  platform = 'linux/amd64'
  snapshotter = '%s'
[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]
  platform = 'linux/amd64'
  snapshotter = '%s'
`, b.Snapshotter, b.VolumeSnapshotter, b.Snapshotter, b.VolumeSnapshotter))
	}
	if b.Snapshotter == "overlayfs" {
		return nil
	}
	return []byte(fmt.Sprintf("version = 3\n\n[plugins.'io.containerd.cri.v1.images']\n  snapshotter = '%s'\n", b.Snapshotter))
}

// windowsSnapshotter is the Windows node's containerd snapshotter for CRI
// images, image volumes and unpacking: windows (wcifs over plain layer
// directories) or vhdx (a chain of differencing VHDXs, one per layer).
type windowsSnapshotter string

func readWindowsSnapshotter(getenv func(string) string) (windowsSnapshotter, error) {
	switch s := getenv("LABCONTAINERS_WINDOWS_SNAPSHOTTER"); s {
	case "", "windows":
		return "windows", nil
	case "vhdx":
		return "vhdx", nil
	default:
		return "", fmt.Errorf("unsupported Windows snapshotter %q", s)
	}
}

// runtimeConfig selects the snapshotter the way the containerd playbook does
// for containerd_snapshotter: unpack and differ, the CRI image snapshotter,
// and vhdx among the diff service's differs, which CRI unpacks with.
func (s windowsSnapshotter) runtimeConfig(config []byte) []byte {
	if s == "windows" {
		return config
	}
	out := strings.ReplaceAll(string(config), "snapshotter = 'windows'", "snapshotter = '"+string(s)+"'")
	out = strings.ReplaceAll(out, "differ = 'windows'", "differ = '"+string(s)+"'")
	out += "\n[plugins.'io.containerd.cri.v1.images']\n  snapshotter = '" + string(s) + "'\n"
	if diffServiceDefault.MatchString(out) {
		return []byte(diffServiceDefault.ReplaceAllString(out, "${1}['windows', 'windows-lcow', 'vhdx']"))
	}
	return []byte(out + "\n[plugins.'io.containerd.service.v1.diff-service']\n  default = ['windows', 'windows-lcow', 'vhdx']\n")
}

var diffServiceDefault = regexp.MustCompile(`(\[plugins\.'io\.containerd\.service\.v1\.diff-service'\]\s+default = )\['windows', 'windows-lcow'\]`)

// configSHA256 is the digest of the runtime configuration a node runs with
// this snapshotter, given the stage's configuration.
func (s windowsSnapshotter) configSHA256(config []byte) string {
	sum := sha256.Sum256(s.runtimeConfig(config))
	return hex.EncodeToString(sum[:])
}

// images imports into and checks images on this snapshotter.
func (s windowsSnapshotter) images(command []string, localImport bool) runtimeimages.Images {
	return runtimeimages.Images{Command: command, Snapshotter: string(s), LocalImport: localImport}
}

// qualificationRuntimeImages is the qualification's Windows image client, on
// k0s's ctr until an external runtime replaces the command.
func qualificationRuntimeImages(s windowsSnapshotter) runtimeimages.Images {
	return s.images([]string{`C:\LabQualification\k0s.exe`, "ctr"}, false)
}

// windowsSnapshotSource is the snapshot directory in `ctr snapshots mounts`
// output for either Windows snapshotter.
var windowsSnapshotSource = regexp.MustCompile(`-t (?:windows-layer|vhdx) (\S+)`)

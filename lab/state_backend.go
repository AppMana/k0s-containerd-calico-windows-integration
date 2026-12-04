package main

import "fmt"

// linuxStateBackend is the filesystem of the Linux controller's k0s state disk
// and the snapshotter its containerd unpacks images and image volumes with.
type linuxStateBackend struct {
	FS, Snapshotter string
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
	return b, nil
}

func (b linuxStateBackend) String() string { return b.FS + "/" + b.Snapshotter }

// containerdDropIn is the k0s containerd.d configuration selecting a
// snapshotter other than the default overlayfs for CRI images.
func (b linuxStateBackend) containerdDropIn() []byte {
	if b.Snapshotter == "overlayfs" {
		return nil
	}
	return []byte(fmt.Sprintf("version = 3\n\n[plugins.'io.containerd.cri.v1.images']\n  snapshotter = '%s'\n", b.Snapshotter))
}

package main

import (
	_ "embed"
	"fmt"
	"path/filepath"
	"strings"

	labv1 "github.com/appmana/labcontainers/api/v1"
)

//go:embed controller_disk.sh
var controllerDiskScript string

// Read-only gate before writing image payloads or installing k0s. It never
// attempts recovery or formatting when the intended mount is missing.
var controllerDiskMountedScript = controllerDiskMounted("ext4")

func controllerDiskMounted(fs string) string {
	return strings.ReplaceAll(controllerDiskMountedTemplate, "@FS@", fs)
}

const controllerDiskMountedTemplate = `
set -eu
device=/dev/disk/by-id/virtio-lc-k0s-state
state=/var/lib/k0s
uuid=$(blkid -s UUID -o value "$device")
test -n "$uuid"
test "$(findmnt -rn -M "$state" -o UUID)" = "$uuid"
test "$(findmnt -rn -M "$state" -o FSTYPE)" = @FS@
test "$(lsblk -dnr -o MAJ:MIN "$(findmnt -rn -M "$state" -o SOURCE)")" = "$(lsblk -dnr -o MAJ:MIN "$device")"
`

func freshQualificationNodes(withToR bool) map[string]*labv1.NodeExtension {
	nodes := map[string]*labv1.NodeExtension{
		"linux":   {Control: "qga", Disks: []*labv1.Disk{{Name: "k0s-state", SizeBytes: 32 << 30}}},
		"windows": {Control: "qga"},
	}
	if withToR {
		nodes["tor"] = &labv1.NodeExtension{Control: "qga"}
	}
	return nodes
}

func qualificationStateDir(value string) (string, error) {
	if !filepath.IsAbs(value) || filepath.Clean(value) == string(filepath.Separator) {
		return "", fmt.Errorf("LABCONTAINERS_STATE_DIR must be an explicit absolute non-root persistent directory")
	}
	return filepath.Clean(value), nil
}

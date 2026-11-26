package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/appmana/labcontainers/pkg/client"
)

// An optional native candidate lets this gate run against the same pinned
// media before and after a Felix change, without rebuilding the Windows image.
func installServiceEgressCandidate(t *testing.T, ctx context.Context, windows, linux *client.Node) {
	t.Helper()
	binary := os.Getenv("LABCONTAINERS_WINDOWS_SERVICE_EGRESS_BINARY")
	if binary == "" {
		return
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if digest != os.Getenv("LABCONTAINERS_WINDOWS_SERVICE_EGRESS_SHA256") {
		t.Fatal("service egress candidate checksum mismatch")
	}
	const path = `C:\LabQualification\service-egress-calico-node.exe`
	if err := windows.Put(ctx, path, 0755, data); err != nil {
		t.Fatal(err)
	}
	psArgs := func(script string) []string {
		return []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "$ErrorActionPreference='Stop'; " + script}
	}
	check := fmt.Sprintf("(Get-FileHash '%s').Hash", path)
	if out, err := windows.Commands().Exec(ctx, psArgs(check)...); err != nil || !strings.EqualFold(strings.TrimSpace(string(out)), digest) {
		t.Fatalf("guest candidate checksum: %s: %v", out, err)
	}

	// Keep the image's setup script, environment and restart loop. Replace
	// only the call to Felix and leave the node and confd containers intact.
	const bootstrap = `$ErrorActionPreference='Stop'
$src=Get-Content -Raw (Join-Path $env:CONTAINER_SANDBOX_MOUNT_POINT 'CalicoWindows\felix-service.ps1')
$old='.\calico-node.exe -felix'
if (!$src.Contains($old)) {throw 'Unrecognized Felix entry point'}
& ([scriptblock]::Create($src.Replace($old,'C:\LabQualification\service-egress-calico-node.exe -felix')))`
	patch := map[string]any{"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []map[string]any{{
		"name": "felix", "command": []string{"powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command"}, "args": []string{strings.ReplaceAll(bootstrap, "\n", "; ")},
	}}}}}}
	body, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	if out, err := linux.Commands().Exec(ctx, "k0s", "kubectl", "-n", "kube-system", "patch", "ds/calico-node-windows", "--type=strategic", "-p", string(body)); err != nil {
		t.Fatalf("install candidate: %s: %v", out, err)
	}
	rollout, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	if out, err := linux.Commands().Exec(rollout, "k0s", "kubectl", "-n", "kube-system", "rollout", "status", "ds/calico-node-windows", "--timeout=5m"); err != nil {
		t.Fatalf("candidate rollout: %s: %v", out, err)
	}
	if out, err := windows.Commands().Exec(ctx, psArgs(`if (!(Get-Process service-egress-calico-node | Where-Object Path -eq 'C:\LabQualification\service-egress-calico-node.exe')) {throw 'Candidate Felix process missing'}`)...); err != nil {
		t.Fatalf("candidate process: %s: %v", out, err)
	}
	t.Logf("Windows Felix candidate SHA256=%s", digest)
}

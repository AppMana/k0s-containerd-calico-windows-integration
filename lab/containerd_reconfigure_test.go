package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReconfigureArgsRunTheTransactionUnderWindowsPowerShell(t *testing.T) {
	got := reconfigureArgs("cimfs", reconfigureConfigPath, true)
	want := []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", `C:\LabQualification\reconfigure-transaction.ps1`,
		"-Mode", "Reconfigure", "-Snapshotter", "cimfs", "-ConfigPath", `C:\LabQualification\runtime.toml`, "-Inspect"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%q", got)
	}
	if got := reconfigureArgs("windows", reconfigureConfigPath, false); got[len(got)-1] == "-Inspect" {
		t.Fatalf("%q", got)
	}
	if got := strings.Join(reconfigureArgs("windows", "", true), " "); strings.Contains(got, "-ConfigPath") || !strings.HasSuffix(got, "-Snapshotter windows -Inspect") {
		t.Fatalf("default config path: %s", got)
	}
}

func TestPluginOK(t *testing.T) {
	out := "TYPE                                   ID                       PLATFORMS      STATUS\r\n" +
		"io.containerd.snapshotter.v1           cimfs                    windows/amd64  ok\r\n" +
		"io.containerd.snapshotter.v1           windows                  windows/amd64  ok\r\n" +
		"io.containerd.cri.v1                   images                   -              ok\r\n" +
		"io.containerd.grpc.v1                  cri                      -              skip\r\n"
	for _, c := range []struct {
		typ, id string
		ok      bool
	}{
		{"io.containerd.snapshotter.v1", "cimfs", true},
		{"io.containerd.cri.v1", "images", true},
		{"io.containerd.grpc.v1", "cri", false},
		{"io.containerd.snapshotter.v1", "btrfs", false},
	} {
		if got := pluginOK(out, c.typ, c.id); got != c.ok {
			t.Errorf("%s %s: %v", c.typ, c.id, got)
		}
	}
	if got := reconfigureServing("windows"); got[0] != [2]string{"io.containerd.snapshotter.v1", "windows"} || len(got) != 3 {
		t.Fatalf("%v", got)
	}
}

func TestReconfigureScriptsParse(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	scripts := map[string]string{
		"state": reconfigureStateScript, "raw": reconfigureRawScript([]string{`C:\s\bin\ctr.exe`, "--namespace", "k8s.io"}),
		"stop": reconfigureStopKubelet, "start": reconfigureStartKubelet, "copy": reconfigureCopyScript,
	}
	for name, script := range scripts {
		path := filepath.Join(t.TempDir(), name+".ps1")
		if err := os.WriteFile(path, []byte(script), 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command",
			`$e=$null; $null=[System.Management.Automation.Language.Parser]::ParseFile('`+path+`',[ref]$null,[ref]$e); $e | ForEach-Object { "$($_.Extent.StartLineNumber): $($_.Message)" }`).CombinedOutput()
		if err != nil || len(strings.TrimSpace(string(out))) != 0 {
			t.Fatalf("%s: %s %v", name, out, err)
		}
	}
}

func TestReconfigureCopyScriptBreaksEverySnapshotterValue(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "runtime.toml")
	if err := os.WriteFile(src, []byte("[plugins.'io.containerd.cri.v1.images']\n  snapshotter = 'cimfs'\n[[x]]\n  snapshotter = 'windows'\n"), 0600); err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer(reconfigureConfigPath, src, `C:\LabQualification\runtime-copy.toml`, filepath.Join(dir, "copy.toml")).Replace(reconfigureCopyScript)
	if out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput(); err != nil {
		t.Fatalf("%s %v", out, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "copy.toml"))
	if err != nil || strings.Count(string(data), "snapshotter = 'bogus'") != 2 {
		t.Fatalf("%s %v", data, err)
	}
}

func TestReconfigureOutputs(t *testing.T) {
	if got := reconfigureResult("x\r\nCHANGED\r\n"); got != "CHANGED" {
		t.Fatalf("%q", got)
	}
	if got := reconfigureResult("UNCHANGED\r\n"); got == "CHANGED" {
		t.Fatal("UNCHANGED read as CHANGED")
	}
	in, err := parseReconfigureInspection(`{"config":"C:\\LabQualification\\runtime.toml","target":"windows","onTarget":false,"snapshotter":"cimfs","unpackSnapshotter":"cimfs","unpackDiffer":"cimfs"}` + "\r\n")
	if err != nil || in.OnTarget || !in.selects("cimfs") || in.selects("windows") || in.Config != reconfigureConfigPath || in.Target != "windows" {
		t.Fatalf("%+v %v", in, err)
	}
}

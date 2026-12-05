package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	v1 "k8s.io/api/core/v1"
)

func TestPowerShellInvocationQuotesEveryArgument(t *testing.T) {
	got := psInvocation([]string{`C:\LabQualification\k0s.exe`, "ctr", "it's"})
	if want := `& 'C:\LabQualification\k0s.exe' 'ctr' 'it''s'`; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestImageVolumeWindowsImageScriptRunsTheCtrSubcommand(t *testing.T) {
	script := imageVolumeWindowsImageScript([]string{`C:\LabQualification\k0s.exe`, "ctr"}, "cimfs")
	if want := `& 'C:\LabQualification\k0s.exe' 'ctr' --namespace k8s.io images import --local --snapshotter cimfs $archive`; !strings.Contains(script, want) {
		t.Fatalf("script does not run %q:\n%s", want, script)
	}
}

func TestHostProcessChurnPod(t *testing.T) {
	p := hostProcessChurnPod("hp-a-7-0", "a-7")
	s := p.Spec
	w := s.SecurityContext.WindowsOptions
	if w == nil || w.HostProcess == nil || !*w.HostProcess || w.RunAsUserName == nil || *w.RunAsUserName != `NT AUTHORITY\SYSTEM` {
		t.Fatalf("not a SYSTEM HostProcess pod: %+v", w)
	}
	if !s.HostNetwork || s.RestartPolicy != v1.RestartPolicyNever || *s.TerminationGracePeriodSeconds != 5 || s.NodeSelector["kubernetes.io/os"] != "windows" {
		t.Fatalf("pod spec: %+v", s)
	}
	if p.Namespace != hostProcessNamespace || p.Labels[hostProcessCycleLabel] != "a-7" || p.Name != "hp-a-7-0" {
		t.Fatalf("pod meta: %+v", p.ObjectMeta)
	}
	if len(s.Containers) != 1 {
		t.Fatalf("containers: %d", len(s.Containers))
	}
	c := s.Containers[0]
	if c.Image != hostProcessImage || c.ImagePullPolicy != v1.PullNever {
		t.Fatalf("image: %s %s", c.Image, c.ImagePullPolicy)
	}
	want := []string{"cmd.exe", "/S", "/C", `dir %CONTAINER_SANDBOX_MOUNT_POINT% >NUL && echo %COMPUTERNAME%>%CONTAINER_SANDBOX_MOUNT_POINT%\probe.txt && type %CONTAINER_SANDBOX_MOUNT_POINT%\probe.txt`}
	if !reflect.DeepEqual(c.Command, want) {
		t.Fatalf("command %q", c.Command)
	}
}

func TestHostProcessLogMatches(t *testing.T) {
	log := strings.Join([]string{
		`time="x" level=info msg="RunPodSandbox for hp-a-1-0"`,
		`time="x" level=error msg="Failed to Mount layer: The process cannot access the file because it is being used by another process."`,
		`time="x" level=warning msg="mutex Still Owned after unlock"`,
		`time="x" level=error msg="unrelated"`,
		`ntstatus 0xC0000043 from bind filter`,
	}, "\n")
	counts, errs := hostProcessLogMatches(log)
	want := map[string]int{"still owned": 1, "failed to mount": 1, "the process cannot access the file": 1, "bind filter": 1, "0xc000": 1}
	for _, p := range hostProcessLogPatterns {
		if counts[p] != want[p] {
			t.Errorf("%q: %d, want %d", p, counts[p], want[p])
		}
	}
	if len(errs) != 2 || !strings.Contains(errs[1], "unrelated") {
		t.Fatalf("error lines %q", errs)
	}
}

func TestHostProcessInventoryDiff(t *testing.T) {
	before := map[string]string{"IV_HP_CIM_VOLUMES": "3", "IV_HP_GETVOLUME_CIMFS": "3", "IV_HP_NOMOUNT_VOLUMES": "4", "IV_HP_SNAPSHOTS": "10", "IV_HP_SNAPSHOT_DIRS": "10",
		"IV_HP_BINDFLT_INSTANCES": "2", "IV_HP_BINDFLT_MAPPINGS": "n/a", "IV_HP_COMPUTE_SYSTEMS": "0", "IV_HP_COMPUTE_PROCESSES": "0", "IV_HP_CRI_OBJECTS": "0", "IV_HP_DUMPS": "0", "IV_HP_VOLUMES_FS": "NTFS:2;CimFS:3"}
	same := map[string]string{}
	for k, v := range before {
		same[k] = v
	}
	if d := hostProcessInventoryDiff(before, same); len(d) != 0 {
		t.Fatalf("equal inventories differ: %v", d)
	}
	after := map[string]string{}
	for k, v := range before {
		after[k] = v
	}
	after["IV_HP_CIM_VOLUMES"] = "5"
	after["IV_HP_SNAPSHOTS"] = "12"
	delete(after, "IV_HP_DUMPS")
	d := hostProcessInventoryDiff(before, after)
	if len(d) != 3 || !strings.Contains(strings.Join(d, ";"), "IV_HP_CIM_VOLUMES 3 -> 5") || !strings.Contains(strings.Join(d, ";"), "IV_HP_DUMPS missing") {
		t.Fatalf("diff %v", d)
	}
}

func TestHostProcessHeartbeat(t *testing.T) {
	var h hostProcessHeartbeat
	for _, ok := range []bool{true, false, false, true, false, false, false, true} {
		h.record(ok)
	}
	if h.maxMissed != 3 || h.missed != 0 || h.samples != 8 || !h.lost() {
		t.Fatalf("%+v", h)
	}
	var fine hostProcessHeartbeat
	for _, ok := range []bool{false, false, true, false, false} {
		fine.record(ok)
	}
	if fine.lost() {
		t.Fatalf("two misses in a row is not lost: %+v", fine)
	}
}

func TestHostProcessImageScriptReportsTheImportedDigest(t *testing.T) {
	script := hostProcessImageScript([]string{`C:\LabQualification\k0s.exe`, "ctr"}, "cimfs")
	for _, want := range []string{`images import --local --snapshotter cimfs $archive`, `-eq '` + hostProcessImage + `'`, `"IV_HP_IMAGE_DIGEST=`} {
		if !strings.Contains(script, want) {
			t.Fatalf("missing %q in\n%s", want, script)
		}
	}
}

func TestHostProcessCRIObjectsFiltersEachPod(t *testing.T) {
	script := hostProcessCRIObjectsScript([]string{`C:\LabQualification\k0s.exe`, "ctr"}, []string{"hp-b-1-0", "hp-b-1-1"})
	if want := `containers ls -q 'labels.io.kubernetes.pod.name==hp-b-1-0' 'labels.io.kubernetes.pod.name==hp-b-1-1'`; !strings.Contains(script, want) {
		t.Fatalf("missing %q in\n%s", want, script)
	}
}

func TestHostProcessScriptsParse(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	ctr := []string{`C:\LabQualification\k0s.exe`, "ctr"}
	scripts := map[string]string{
		"node":      hostProcessNodeScript,
		"image":     hostProcessImageScript(ctr, "cimfs"),
		"inventory": hostProcessInventoryScript(ctr, "cimfs"),
		"events":    hostProcessEventsScript("2026-12-04T00:00:00.0000000Z"),
		"cri":       hostProcessCRIObjectsScript(ctr, []string{"hp-b-1-0", "hp-b-1-1"}),
		"dumps":     hostProcessDumpScript("2026-12-04T00:00:00.0000000Z"),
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

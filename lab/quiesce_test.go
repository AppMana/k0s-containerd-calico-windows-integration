package main

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestQuiesceGateWaitsForAQuietWindow(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	g := quiesceGate{ThresholdBytesPerSecond: 1000000, Hold: 300 * time.Millisecond, Bound: 5 * time.Second, Interval: 50 * time.Millisecond}
	d := quiesceDiagnostics{Processes: `@()`, Files: `@()`, Defender: `'n/a'`}
	loudThenQuiet := `$script:n++; if($script:n -le 4){ [long]$script:n * 1000000000000 } else { [long]4000000000000 }`
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", g.windowsScriptWith(loudThenQuiet, d)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	m, err := parseImageVolumeMeasurements(string(out))
	if err != nil || m["IV_QUIESCE_OK"] != "1" {
		t.Fatalf("%s %v", out, err)
	}
	if us, err := requireMicroseconds(m, "IV_QUIESCE_US"); err != nil || us < int64(g.Hold/time.Microsecond) {
		t.Fatalf("waited %dus: %v", us, err)
	}
	g.Bound = 400 * time.Millisecond
	out, err = exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", g.windowsScriptWith(`$script:n++; [long]$script:n * 1000000000000`, d)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if m, err := parseImageVolumeMeasurements(string(out)); err != nil || m["IV_QUIESCE_OK"] != "0" || m["IV_QUIESCE_LAST_RATE"] == "" {
		t.Fatalf("never-quiet node passed: %s %v", out, err)
	}
}

func TestQuiesceGateLinux(t *testing.T) {
	g := quiesceGate{ThresholdBytesPerSecond: 1000000, Hold: 300 * time.Millisecond, Bound: 5 * time.Second, Interval: 50 * time.Millisecond}
	dir := t.TempDir()
	counter := `n=$(( $(cat ` + dir + `/n 2>/dev/null || echo 0) + 1 )); echo $n > ` + dir + `/n; if [ $n -le 4 ]; then echo $(( n * 1000000000000 )); else echo 4000000000000; fi`
	out, err := exec.Command("bash", "-c", g.linuxScript(counter)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	m, err := parseImageVolumeMeasurements(string(out))
	if err != nil || m["IV_QUIESCE_OK"] != "1" {
		t.Fatalf("%s %v", out, err)
	}
	g.Bound = 400 * time.Millisecond
	out, err = exec.Command("bash", "-c", g.linuxScript(`n=$(( $(cat `+dir+`/m 2>/dev/null || echo 0) + 1 )); echo $n > `+dir+`/m; echo $(( n * 1000000000000 ))`)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if m, err := parseImageVolumeMeasurements(string(out)); err != nil || m["IV_QUIESCE_OK"] != "0" {
		t.Fatalf("never-quiet node passed: %s %v", out, err)
	}
}

// A btrfs state disk commits its transaction every 30 s, a burst above the
// per-second threshold; the Linux gate passes once the trailing Hold window
// averages under the threshold, and still fails on sustained write-back.
func TestQuiesceGateLinuxToleratesPeriodicCommits(t *testing.T) {
	g := quiesceGate{ThresholdBytesPerSecond: 1000000, Hold: 300 * time.Millisecond, Bound: 5 * time.Second, Interval: 50 * time.Millisecond}
	dir := t.TempDir()
	periodic := `n=$(( $(cat ` + dir + `/p 2>/dev/null || echo 0) + 1 )); echo $n > ` + dir + `/p; echo $(( (n / 5) * 100000 ))`
	out, err := exec.Command("bash", "-c", g.linuxScript(periodic)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	m, err := parseImageVolumeMeasurements(string(out))
	if err != nil || m["IV_QUIESCE_OK"] != "1" {
		t.Fatalf("periodic 100 kB commits every 250 ms kept the gate closed: %s %v", out, err)
	}
	bursts := strings.Split(m["IV_QUIESCE_BURSTS"], ";")
	if m["IV_QUIESCE_BURSTS"] == "" {
		t.Fatalf("gate did not name the bursts it waited through: %s", out)
	}
	for _, b := range bursts {
		if ms, bytes, ok := strings.Cut(b, ":"); !ok || ms == "" || bytes != "100000" {
			t.Fatalf("burst %q is not <ms since start>:<bytes>: %s", b, out)
		}
	}
	g.Bound = time.Second
	sustained := `n=$(( $(cat ` + dir + `/s 2>/dev/null || echo 0) + 1 )); echo $n > ` + dir + `/s; echo $(( n * 200000 ))`
	out, err = exec.Command("bash", "-c", g.linuxScript(sustained)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if m, err := parseImageVolumeMeasurements(string(out)); err != nil || m["IV_QUIESCE_OK"] != "0" {
		t.Fatalf("4 MB/s of sustained write-back passed: %s %v", out, err)
	}
}

func TestMeasuredCasesUseTheProductionGate(t *testing.T) {
	g := imageVolumeQuiesce
	if g.ThresholdBytesPerSecond != 1000000 || g.Hold != 30*time.Second || g.Bound != 10*time.Minute || g.Interval != time.Second {
		t.Fatalf("%+v", g)
	}
	if !strings.Contains(g.windowsScript(imageVolumeWindowsWrittenCounter), "DiskWriteBytesPersec") || !strings.Contains(g.linuxScript(imageVolumeLinuxWrittenCounter), "virtio-lc-k0s-state") {
		t.Fatal("gate does not read the measured disk")
	}
}

func TestQuiesceGateNamesTheWritersWhenTheNodeNeverGoesQuiet(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	g := quiesceGate{ThresholdBytesPerSecond: 1000000, Hold: 300 * time.Millisecond, Bound: 1500 * time.Millisecond, Interval: 50 * time.Millisecond}
	d := quiesceDiagnostics{
		Processes: `$script:p++; @([pscustomobject]@{Name='felix'; IDProcess=42; IOWriteBytesPersec=[long]$script:p*100000000}, [pscustomobject]@{Name='idle'; IDProcess=7; IOWriteBytesPersec=[long]5})`,
		Files:     `@([pscustomobject]@{FullName='C:\var\log\calico\felix.log'; Length=[long]123456; LastWriteTimeUtc=[datetime]'2026-12-06T00:49:00Z'})`,
		Defender:  `'RealTimeProtectionEnabled=True'`,
	}
	run := func(counter string) map[string]string {
		t.Helper()
		out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", g.windowsScriptWith(counter, d)).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v", out, err)
		}
		m, err := parseImageVolumeMeasurements(string(out))
		if err != nil {
			t.Fatalf("%s %v", out, err)
		}
		return m
	}
	m := run(`$script:n++; [long]$script:n * 1000000000000`)
	if m["IV_QUIESCE_OK"] != "0" {
		t.Fatalf("never-quiet node passed: %v", m)
	}
	writers := m["IV_QUIESCE_WRITERS"]
	if !strings.HasPrefix(writers, "felix:42:") || strings.Contains(writers, "idle") {
		t.Fatalf("writers over the last hold window: %q", writers)
	}
	if span := m["IV_QUIESCE_WRITERS_SPAN_US"]; span == "" || span == "0" {
		t.Fatalf("writer sample span: %q", span)
	}
	if m["IV_QUIESCE_FILES"] != `C:\var\log\calico\felix.log|123456|2026-12-06T00:49:00.0000000Z` {
		t.Fatalf("recently written files: %q", m["IV_QUIESCE_FILES"])
	}
	if m["IV_QUIESCE_DEFENDER"] != "RealTimeProtectionEnabled=True" {
		t.Fatalf("defender: %q", m["IV_QUIESCE_DEFENDER"])
	}
	m = run(`[long]5`)
	if m["IV_QUIESCE_OK"] != "1" {
		t.Fatalf("quiet node failed: %v", m)
	}
	for _, k := range []string{"IV_QUIESCE_WRITERS", "IV_QUIESCE_FILES", "IV_QUIESCE_DEFENDER"} {
		if _, ok := m[k]; ok {
			t.Fatalf("%s on a quiet node: %v", k, m)
		}
	}
}

func TestWindowsGateDiagnosticsReadTheNode(t *testing.T) {
	s := imageVolumeQuiesce.windowsScript(imageVolumeWindowsWrittenCounter)
	for _, want := range []string{"Win32_PerfRawData_PerfProc_Process", "IOWriteBytesPersec", `C:\var`, `C:\ProgramData`, `C:\Windows\Temp`, "Get-MpComputerStatus", "RealTimeProtectionEnabled"} {
		if !strings.Contains(s, want) {
			t.Errorf("gate script does not read %s", want)
		}
	}
}

func TestVHDXSetupFlushesTheBaseBeforeTheGate(t *testing.T) {
	s := imageVolumeVHDXSetup
	detach, flush := strings.Index(s, `"detach vdisk"`), strings.Index(s, "Write-VolumeCache -DriveLetter C")
	if detach < 0 || flush < detach || !strings.Contains(s[flush:], "IV_BASE_FLUSH_US") {
		t.Fatal("the vhdx setup does not flush C: after detaching the base and report how long it took")
	}
}

func TestWindowsImageImportFlushesVolumeCache(t *testing.T) {
	s := imageVolumeWindowsImageScript([]string{"ctr.exe"}, "windows")
	rm, flush := strings.Index(s, "Remove-Item -Force $archive"), strings.Index(s, "Write-VolumeCache -DriveLetter C")
	if rm < 0 || flush < rm || !strings.Contains(s[flush:], "IV_IMPORT_FLUSH_US") {
		t.Fatal("windows image import does not flush C: before reporting post-import free space")
	}
}

func TestQuiesceGateWindowsToleratesPeriodicBursts(t *testing.T) {
	s := imageVolumeQuiesce.windowsScript(imageVolumeWindowsWrittenCounter)
	if !strings.Contains(s, "$ts.RemoveAt(0)") || !strings.Contains(s, "($c-$cs[0])/$span") {
		t.Fatal("windows quiesce gate does not average writes over the trailing hold window")
	}
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		return
	}
	g := quiesceGate{ThresholdBytesPerSecond: 1000000, Hold: 300 * time.Millisecond, Bound: 5 * time.Second, Interval: 50 * time.Millisecond}
	d := quiesceDiagnostics{Processes: `@()`, Files: `@()`, Defender: `'n/a'`}
	periodic := `$script:n++; [long]([math]::Floor($script:n / 5) * 100000)`
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", g.windowsScriptWith(periodic, d)).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if m, err := parseImageVolumeMeasurements(string(out)); err != nil || m["IV_QUIESCE_OK"] != "1" {
		t.Fatalf("periodic 100 kB bursts kept windows gate closed: %s %v", out, err)
	}
}

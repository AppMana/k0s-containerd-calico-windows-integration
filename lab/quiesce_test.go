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
	loudThenQuiet := `$script:n++; if($script:n -le 4){ [long]$script:n * 1000000000000 } else { [long]4000000000000 }`
	out, err := exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", g.windowsScript(loudThenQuiet)).CombinedOutput()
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
	out, err = exec.Command(pwsh, "-NoProfile", "-NonInteractive", "-Command", g.windowsScript(`$script:n++; [long]$script:n * 1000000000000`)).CombinedOutput()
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

func TestMeasuredCasesUseTheProductionGate(t *testing.T) {
	g := imageVolumeQuiesce
	if g.ThresholdBytesPerSecond != 1000000 || g.Hold != 30*time.Second || g.Bound != 10*time.Minute || g.Interval != time.Second {
		t.Fatalf("%+v", g)
	}
	if !strings.Contains(g.windowsScript(imageVolumeWindowsWrittenCounter), "DiskWriteBytesPersec") || !strings.Contains(g.linuxScript(imageVolumeLinuxWrittenCounter), "virtio-lc-k0s-state") {
		t.Fatal("gate does not read the measured disk")
	}
}

package main

import (
	"fmt"
	"time"
)

// quiesceGate waits, before a baseline or a measured case, until the node's
// measured disk has written less than ThresholdBytesPerSecond for Hold
// without a break, and reports how long that took. A node that does not get
// there within Bound fails the case: its numbers would include write-back
// from earlier work.
type quiesceGate struct {
	ThresholdBytesPerSecond int64
	Hold, Bound, Interval   time.Duration
}

var imageVolumeQuiesce = quiesceGate{ThresholdBytesPerSecond: 1000000, Hold: 30 * time.Second, Bound: 10 * time.Minute, Interval: time.Second}

// The cumulative bytes written to the disk the measurements sample.
const (
	imageVolumeWindowsWrittenCounter = `$d=@(Get-CimInstance Win32_PerfRawData_PerfDisk_PhysicalDisk | Where-Object { $_.Name -ne '_Total' -and ($_.Name -split ' ') -contains 'C:' }); if($d.Count -ne 1){throw "expected one physical disk holding C:, found $($d.Count)"}; [long]$d[0].DiskWriteBytesPersec`
	imageVolumeLinuxWrittenCounter   = `dev=$(basename "$(readlink -f /dev/disk/by-id/virtio-lc-k0s-state)"); set -- $(cat "/sys/block/$dev/stat"); echo $(( $7 * 512 ))`
)

// windowsScript runs the gate on the node; counter is a PowerShell expression
// returning the cumulative bytes written.
func (g quiesceGate) windowsScript(counter string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
function Counter { %s }
$threshold=[double]%d; $hold=[double]%f; $bound=[double]%f; $interval=%d
$w=[Diagnostics.Stopwatch]::StartNew()
$prev=[double](Counter); $prevT=$w.Elapsed.TotalSeconds; $quiet=0.0; $rate=0.0
while($true){
  Start-Sleep -Milliseconds $interval
  $c=[double](Counter); $t=$w.Elapsed.TotalSeconds
  $rate=($c-$prev)/($t-$prevT)
  if($rate -lt $threshold){ $quiet+=($t-$prevT) } else { $quiet=0.0 }
  $prev=$c; $prevT=$t
  if($quiet -ge $hold){ "IV_QUIESCE_OK=1"; break }
  if($t -ge $bound){ "IV_QUIESCE_OK=0"; break }
}
"IV_QUIESCE_US=$([long]($w.Elapsed.Ticks/10))"
"IV_QUIESCE_LAST_RATE=$([long]$rate)"
`, counter, g.ThresholdBytesPerSecond, g.Hold.Seconds(), g.Bound.Seconds(), g.Interval.Milliseconds())
}

// linuxScript is the gate in bash; counter is a command printing the
// cumulative bytes written.
func (g quiesceGate) linuxScript(counter string) string {
	return fmt.Sprintf(`set -eu
counter() { %s; }
threshold=%d hold_ns=%d bound_ns=%d interval=%s
start=$(date +%%s%%N)
prev=$(counter); prev_t=$start; quiet=0; rate=0
while :; do
  sleep "$interval"
  c=$(counter); now=$(date +%%s%%N)
  dt=$(( now - prev_t )); [ "$dt" -gt 0 ] || dt=1
  rate=$(( (c - prev) * 1000000000 / dt ))
  if [ "$rate" -lt "$threshold" ]; then quiet=$(( quiet + dt )); else quiet=0; fi
  prev=$c; prev_t=$now
  if [ "$quiet" -ge "$hold_ns" ]; then echo IV_QUIESCE_OK=1; break; fi
  if [ $(( now - start )) -ge "$bound_ns" ]; then echo IV_QUIESCE_OK=0; break; fi
done
echo "IV_QUIESCE_US=$(( ($(date +%%s%%N) - start) / 1000 ))"
echo "IV_QUIESCE_LAST_RATE=$rate"
`, counter, g.ThresholdBytesPerSecond, g.Hold.Nanoseconds(), g.Bound.Nanoseconds(), fmt.Sprintf("%.3f", g.Interval.Seconds()))
}

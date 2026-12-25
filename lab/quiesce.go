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

// quiesceDiagnostics are PowerShell expressions the Windows gate evaluates to
// name what kept the node writing when it never goes quiet. Processes returns
// objects with Name, IDProcess and a cumulative IOWriteBytesPersec; Files
// returns files with FullName, Length and LastWriteTimeUtc; Defender returns
// a string.
type quiesceDiagnostics struct {
	Processes, Files, Defender string
}

var imageVolumeWindowsDiagnostics = quiesceDiagnostics{
	Processes: `Get-CimInstance Win32_PerfRawData_PerfProc_Process | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' } | Select-Object Name, IDProcess, IOWriteBytesPersec`,
	Files:     `$since=[DateTime]::UtcNow.AddSeconds(-$bound); Get-ChildItem -LiteralPath 'C:\var','C:\ProgramData','C:\Windows\Temp' -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -gt $since } | Sort-Object Length -Descending | Select-Object -First 20`,
	Defender:  `try { $s=Get-MpComputerStatus; "RealTimeProtectionEnabled=$($s.RealTimeProtectionEnabled) OnAccessProtectionEnabled=$($s.OnAccessProtectionEnabled) IoavProtectionEnabled=$($s.IoavProtectionEnabled) BehaviorMonitorEnabled=$($s.BehaviorMonitorEnabled) AMRunningMode=$($s.AMRunningMode)" } catch { "unavailable: $_" }`,
}

// quiesceFileScanSeconds bounds the recently-written file scan of a failed
// gate; C:\ProgramData holds the containerd root.
const quiesceFileScanSeconds = 180

// windowsScript runs the gate on the node; counter is a PowerShell expression
// returning the cumulative bytes written.
func (g quiesceGate) windowsScript(counter string) string {
	return g.windowsScriptWith(counter, imageVolumeWindowsDiagnostics)
}

// windowsScriptWith keeps a trailing Hold-length sliding window of cumulative
// bytes written so periodic 1s NTFS writeback bursts do not reset the gate
// when sustained write-back averages under ThresholdBytesPerSecond. It also
// keeps a per-process write snapshot at least Hold old, so a gate that fails
// reports each process's write rate over the last hold window, then the
// largest files written within Bound and Defender's state.
func (g quiesceGate) windowsScriptWith(counter string, d quiesceDiagnostics) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
function Counter { %s }
function Writers { $h=@{}; foreach($p in @(%s)){ $h["$($p.Name):$($p.IDProcess)"]=[double]$p.IOWriteBytesPersec }; $h }
$threshold=[double]%d; $hold=[double]%f; $bound=[double]%f; $interval=%d
$w=[Diagnostics.Stopwatch]::StartNew()
$ts=New-Object System.Collections.Generic.List[double]
$cs=New-Object System.Collections.Generic.List[double]
$t0=$w.Elapsed.TotalSeconds; $c0=[double](Counter)
[void]$ts.Add($t0); [void]$cs.Add($c0)
$ok=0; $rate=0.0
$snap=Writers; $snapT=$t0; $older=$null; $olderT=0.0
while($true){
  Start-Sleep -Milliseconds $interval
  $c=[double](Counter); $t=$w.Elapsed.TotalSeconds
  [void]$ts.Add($t); [void]$cs.Add($c)
  while($ts.Count -gt 2 -and ($t-$ts[1]) -ge $hold){ $ts.RemoveAt(0); $cs.RemoveAt(0) }
  $span=$t-$ts[0]; if($span -le 0){ $span=1e-6 }
  $rate=($c-$cs[0])/$span
  if($span -ge $hold -and $rate -lt $threshold){ $ok=1; "IV_QUIESCE_OK=1"; break }
  if($t -ge $bound){ $ok=0; "IV_QUIESCE_OK=0"; break }
  if(($t-$snapT) -ge $hold){ $older=$snap; $olderT=$snapT; $snap=Writers; $snapT=$t }
}
"IV_QUIESCE_US=$([long]($w.Elapsed.Ticks/10))"
"IV_QUIESCE_LAST_RATE=$([long]$rate)"
if($ok -ne 1){
  if($older -eq $null){ $older=$snap; $olderT=$snapT }
  $now=Writers; $nowT=$w.Elapsed.TotalSeconds; $span=$nowT-$olderT
  $rates=foreach($k in $now.Keys){ if($older.ContainsKey($k)){ $r=($now[$k]-$older[$k])/$span; if($r -gt 0){ [pscustomobject]@{Key=$k; Rate=$r} } } }
  "IV_QUIESCE_WRITERS=$((@($rates | Sort-Object Rate -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Key):$([long]$_.Rate)" })) -join ';')"
  "IV_QUIESCE_WRITERS_SPAN_US=$([long]($span*1000000))"
  $scan=Start-Job -ArgumentList $bound -ScriptBlock { param($bound) @(%s) | ForEach-Object { "$($_.FullName)|$($_.Length)|$($_.LastWriteTimeUtc.ToUniversalTime().ToString('o'))" } }
  if(Wait-Job $scan -Timeout %d){ $files=@(Receive-Job $scan) } else { Stop-Job $scan; $files=@("scan timed out after %ds") }
  Remove-Job $scan -Force
  "IV_QUIESCE_FILES=$($files -join ';')"
  "IV_QUIESCE_DEFENDER=$(%s)"
}
`, counter, d.Processes, g.ThresholdBytesPerSecond, g.Hold.Seconds(), g.Bound.Seconds(), g.Interval.Milliseconds(), d.Files, quiesceFileScanSeconds, quiesceFileScanSeconds, d.Defender)
}

// linuxScript is the gate in bash; counter is a command printing the
// cumulative bytes written. The node is quiet once the bytes written over the
// trailing Hold window average under the threshold: a btrfs state disk
// commits its transaction every 30 s, one burst per Hold, which a
// per-interval threshold never lets through. IV_QUIESCE_BURSTS lists the
// last 40 intervals that wrote at or above the threshold, as <ms since the
// gate started>:<bytes>, so their cadence shows what kept writing.
func (g quiesceGate) linuxScript(counter string) string {
	return fmt.Sprintf(`set -eu
counter() { %s; }
threshold=%d hold_ns=%d bound_ns=%d interval=%s
start=$(date +%%s%%N)
ts=("$start"); cs=("$(counter)"); rate=0; bursts=()
while :; do
  sleep "$interval"
  c=$(counter); now=$(date +%%s%%N)
  step=$(( now - ts[${#ts[@]}-1] )); [ "$step" -gt 0 ] || step=1
  written=$(( c - cs[${#cs[@]}-1] ))
  if [ $(( written * 1000000000 / step )) -ge "$threshold" ]; then
    bursts+=("$(( (now - start) / 1000000 )):$written")
    [ "${#bursts[@]}" -le 40 ] || bursts=("${bursts[@]:1}")
  fi
  ts+=("$now"); cs+=("$c")
  # Keep the newest sample at least Hold old as the start of the window.
  while [ "${#ts[@]}" -gt 2 ] && [ $(( now - ts[1] )) -ge "$hold_ns" ]; do ts=("${ts[@]:1}"); cs=("${cs[@]:1}"); done
  span=$(( now - ts[0] )); [ "$span" -gt 0 ] || span=1
  rate=$(( (c - cs[0]) * 1000000000 / span ))
  if [ "$span" -ge "$hold_ns" ] && [ "$rate" -lt "$threshold" ]; then echo IV_QUIESCE_OK=1; break; fi
  if [ $(( now - start )) -ge "$bound_ns" ]; then echo IV_QUIESCE_OK=0; break; fi
done
echo "IV_QUIESCE_US=$(( ($(date +%%s%%N) - start) / 1000 ))"
echo "IV_QUIESCE_LAST_RATE=$rate"
echo "IV_QUIESCE_BURSTS=$(IFS=';'; echo "${bursts[*]}")"
`, counter, g.ThresholdBytesPerSecond, g.Hold.Nanoseconds(), g.Bound.Nanoseconds(), fmt.Sprintf("%.3f", g.Interval.Seconds()))
}

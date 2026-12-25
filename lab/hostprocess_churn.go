package main

import (
	"fmt"
	"sort"
	"strings"

	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The vhdx HostProcess go/no-go: every HostProcess pod on a vhdx CRI
// snapshotter activates a scratch VHDX over its image's layer chain and binds
// the volume root to C:\hpc through bindflt. hcsshim de9abdc1 recorded bindflt
// mappings onto UnionFS/CimFS volumes bugchecking or hanging Windows Server
// 2022 20348 within tens of mount cycles; the inventory still counts CimFS
// volumes, which a vhdx node has none of. The image is the one a production
// HostProcess DaemonSet runs, so the layer chain matches; its nanoserver base
// has no PowerShell, so the probe uses the image's cmd.exe to read and write
// through the C:\hpc binding onto the scratch.
const (
	hostProcessNamespace      = "hp-churn"
	hostProcessCycleLabel     = "hp-cycle"
	hostProcessImage          = "ghcr.io/appmana/spegel:v0.8.0-windows.2-windows-amd64"
	hostProcessImageDigest    = "sha256:7c48f6abfe17c81825148246edc0174c07508da70ff6819263b3ef470e8bc75f"
	hostProcessSerialCycles   = 200
	hostProcessParallelCycles = 100
	hostProcessParallelPods   = 4
	hostProcessProbeCommand   = `dir %CONTAINER_SANDBOX_MOUNT_POINT% >NUL && echo %COMPUTERNAME%>%CONTAINER_SANDBOX_MOUNT_POINT%\probe.txt && type %CONTAINER_SANDBOX_MOUNT_POINT%\probe.txt`
)

func hostProcessChurnPod(name, cycle string) *v1.Pod {
	hostProcess, grace := true, int64(5)
	user := `NT AUTHORITY\SYSTEM`
	return &v1.Pod{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: hostProcessNamespace, Labels: map[string]string{hostProcessCycleLabel: cycle}},
		Spec: v1.PodSpec{
			NodeSelector:                  map[string]string{"kubernetes.io/os": "windows"},
			HostNetwork:                   true,
			RestartPolicy:                 v1.RestartPolicyNever,
			TerminationGracePeriodSeconds: &grace,
			SecurityContext:               &v1.PodSecurityContext{WindowsOptions: &v1.WindowsSecurityContextOptions{HostProcess: &hostProcess, RunAsUserName: &user}},
			Containers: []v1.Container{{
				Name: "probe", Image: hostProcessImage, ImagePullPolicy: v1.PullNever,
				Command: []string{"cmd.exe", "/S", "/C", hostProcessProbeCommand},
			}},
		},
	}
}

// psInvocation renders argv as a PowerShell call with every argument quoted.
func psInvocation(argv []string) string {
	quoted := make([]string, len(argv))
	for i, a := range argv {
		quoted[i] = "'" + strings.ReplaceAll(a, "'", "''") + "'"
	}
	return "& " + strings.Join(quoted, " ")
}

// Lock, mount and binding failures in the containerd log; matched without case.
var hostProcessLogPatterns = []string{
	"still owned", "wait_abandoned", "abandoned mutex", "failed to acquire", "cim lock", "deadline exceeded",
	"failed to mount", "failed to unmount", "applyfilebinding", "bind filter", "the process cannot access the file", "0xc000",
}

func hostProcessLogMatches(log string) (map[string]int, []string) {
	counts := map[string]int{}
	var errs []string
	for _, line := range strings.Split(log, "\n") {
		line = strings.TrimRight(line, "\r")
		lower := strings.ToLower(line)
		for _, p := range hostProcessLogPatterns {
			if strings.Contains(lower, p) {
				counts[p]++
			}
		}
		if strings.Contains(lower, "level=error") {
			errs = append(errs, line)
		}
	}
	return counts, errs
}

// The node inventory compared before the first cycle and after the last.
var hostProcessInventoryKeys = []string{
	"IV_HP_VOLUMES_FS", "IV_HP_CIM_VOLUMES", "IV_HP_GETVOLUME_CIMFS", "IV_HP_NOMOUNT_VOLUMES",
	"IV_HP_SNAPSHOTS", "IV_HP_SNAPSHOT_DIRS", "IV_HP_BINDFLT_INSTANCES", "IV_HP_BINDFLT_MAPPINGS",
	"IV_HP_COMPUTE_SYSTEMS", "IV_HP_COMPUTE_PROCESSES", "IV_HP_CRI_OBJECTS", "IV_HP_DUMPS",
}

func hostProcessInventoryDiff(before, after map[string]string) []string {
	var d []string
	for _, k := range hostProcessInventoryKeys {
		b, okb := before[k]
		a, oka := after[k]
		switch {
		case !okb || !oka:
			d = append(d, k+" missing")
		case a != b:
			d = append(d, fmt.Sprintf("%s %s -> %s", k, b, a))
		}
	}
	sort.Strings(d)
	return d
}

// hostProcessHeartbeat counts consecutive missed node heartbeats; three in a
// row is a hang.
type hostProcessHeartbeat struct {
	samples, missed, maxMissed, notReady int
}

func (h *hostProcessHeartbeat) record(ok bool) {
	h.samples++
	if ok {
		h.missed = 0
		return
	}
	h.missed++
	if h.missed > h.maxMissed {
		h.maxMissed = h.missed
	}
}

func (h *hostProcessHeartbeat) lost() bool { return h.maxMissed >= 3 }

const hostProcessNodeScript = `$ErrorActionPreference='Stop'
$cv=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
"IV_HP_BUILD=$($cv.CurrentBuild).$($cv.UBR)"
"IV_HP_REFS_START=$((Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Services\ReFS).Start)"
"IV_HP_REFS=$((Get-Service refs).Status)"
"IV_HP_HOSTNAME=$env:COMPUTERNAME"
"IV_HP_HCSDIAG=$([bool](Get-Command hcsdiag.exe -ErrorAction SilentlyContinue))"
"IV_HP_BINDFLT_LOADED=$(@(fltmc filters | Where-Object { $_ -match '^\s*bindflt\s' }).Count)"
`

// hostProcessImageScript imports the HostProcess image archive from the
// offline media into the snapshotter once, so cycles measure mount and bind.
func hostProcessImageScript(ctr []string, snapshotter windowsSnapshotter) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$v=Get-Volume -FileSystemLabel LCQUAL; $media="$($v.DriveLetter):\"
$archive=$media+'hostprocess-image.tar'
$want=(Get-Content -Raw ($media+'hostprocess-image.tar.sha256')).Trim().Split(' ')[0]
$got=(Get-FileHash -Algorithm SHA256 $archive).Hash.ToLower()
if($got -ne $want){throw "hostprocess image archive digest $got, want $want"}
"IV_HP_ARCHIVE_SHA256=$got"
%s --namespace k8s.io images import --local --snapshotter %s $archive
if($LASTEXITCODE -ne 0){throw 'hostprocess image import'}
$row=@(%s --namespace k8s.io images ls | Where-Object { ($_ -split '\s+')[0] -eq '%s' })
if($row.Count -ne 1){throw "expected one image row for %s, found $($row.Count)"}
"IV_HP_IMAGE_DIGEST=$(($row[0] -split '\s+')[2])"
`, psInvocation(ctr), snapshotter, psInvocation(ctr), hostProcessImage, hostProcessImage)
}

const hostProcessCRIFilter = `labels.io.kubernetes.pod.namespace==` + hostProcessNamespace

// hostProcessCRIObjectsScript counts the runtime's containers (sandboxes and
// workload containers) of the named test pods; the filters are ORed.
func hostProcessCRIObjectsScript(ctr []string, pods []string) string {
	filters := make([]string, len(pods))
	for i, p := range pods {
		filters[i] = "'labels.io.kubernetes.pod.name==" + p + "'"
	}
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$c=@(%s --namespace k8s.io containers ls -q %s | Where-Object { $_.Trim() })
if($LASTEXITCODE -ne 0){throw 'ctr containers ls'}
"IV_HP_CRI_OBJECTS=$($c.Count)"
`, psInvocation(ctr), strings.Join(filters, " "))
}

// hostProcessInventoryScript records mounted CIM volumes, the snapshotter's
// snapshots and directories, bindflt instances and mappings, compute systems,
// test-pod runtime objects and crash dumps.
func hostProcessInventoryScript(ctr []string, snapshotter windowsSnapshotter) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
function Ctr { %s --namespace k8s.io @args; if($LASTEXITCODE -ne 0){throw "ctr $args exit $LASTEXITCODE"} }
"IV_HP_NODE_TIME=$([DateTime]::UtcNow.ToString('o'))"
$vols=@(Get-CimInstance Win32_Volume)
"IV_HP_VOLUMES_FS=$(($vols | Group-Object { if($_.FileSystem){$_.FileSystem}else{'NONE'} } | Sort-Object Name | ForEach-Object { $_.Name + ':' + $_.Count }) -join ';')"
"IV_HP_CIM_VOLUMES=$(@($vols | Where-Object { $_.FileSystem -eq 'CimFS' }).Count)"
"IV_HP_GETVOLUME_CIMFS=$(@(Get-Volume | Where-Object { [string]$_.FileSystem -eq 'CimFS' -or [string]$_.FileSystemType -eq 'CimFS' }).Count)"
$mv=@(mountvol); $n=0
for($i=0; $i -lt $mv.Count-1; $i++){ if($mv[$i].Trim() -like '\\?\Volume{*' -and $mv[$i+1].Trim() -eq '*** NO MOUNT POINTS ***'){ $n++ } }
"IV_HP_NOMOUNT_VOLUMES=$n"
"IV_HP_SNAPSHOTS=$(@(Ctr snapshots --snapshotter %s ls | Select-Object -Skip 1 | Where-Object { $_.Trim() }).Count)"
$root=Join-Path $env:ProgramData 'containerd\root\io.containerd.snapshotter.v1.%s\snapshots'
if(-not (Test-Path -LiteralPath $root)){throw "no snapshotter directory $root"}
"IV_HP_SNAPSHOT_DIRS=$(@(Get-ChildItem -LiteralPath $root -Force).Count)"
"IV_HP_BINDFLT_INSTANCES=$(@(fltmc instances -f bindflt 2>$null | Where-Object { $_ -match '^\s*bindflt\s' }).Count)"
if(Get-Command Get-BindFilterMapping -ErrorAction SilentlyContinue){ "IV_HP_BINDFLT_MAPPINGS=$(@(Get-BindFilterMapping).Count)" } else { 'IV_HP_BINDFLT_MAPPINGS=n/a' }
if(Get-Command hcsdiag.exe -ErrorAction SilentlyContinue){ "IV_HP_COMPUTE_SYSTEMS=$(@(hcsdiag.exe list | Where-Object { $_.Trim() }).Count)" } else { 'IV_HP_COMPUTE_SYSTEMS=n/a' }
if(Get-Command Get-ComputeProcess -ErrorAction SilentlyContinue){ "IV_HP_COMPUTE_PROCESSES=$(@(Get-ComputeProcess).Count)" } else { 'IV_HP_COMPUTE_PROCESSES=n/a' }
"IV_HP_CRI_OBJECTS=$(@(Ctr containers ls -q '%s' | Where-Object { $_.Trim() }).Count)"
"IV_HP_DUMPS=$(@(Get-Item C:\Windows\MEMORY.DMP -Force -ErrorAction SilentlyContinue).Count + @(Get-ChildItem C:\Windows\Minidump -Filter *.dmp -Force -ErrorAction SilentlyContinue).Count)"
`, psInvocation(ctr), snapshotter, snapshotter, hostProcessCRIFilter)
}

// hostProcessEventsScript prints bugcheck and unexpected-power-loss events and
// every containerd Application log event since start.
func hostProcessEventsScript(start string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$start=[DateTime]::Parse('%s', $null, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
$sys=@(Get-WinEvent -FilterHashtable @{LogName='System'; Id=41,1001; StartTime=$start} -ErrorAction SilentlyContinue)
$bug=@($sys | Where-Object { $_.Id -eq 1001 -and $_.ProviderName -match 'WER-SystemErrorReporting|BugCheck' })
$power=@($sys | Where-Object { $_.Id -eq 41 -and $_.ProviderName -eq 'Microsoft-Windows-Kernel-Power' })
"IV_HP_BUGCHECK_EVENTS=$($bug.Count)"
"IV_HP_KERNEL_POWER_EVENTS=$($power.Count)"
foreach($e in @($bug + $power)){ 'HP_SYSTEM_EVENT ' + $e.TimeCreated.ToString('o') + ' ' + $e.Id + ' ' + ($e.Message -replace '\r?\n',' ') }
$ev=@(Get-WinEvent -FilterHashtable @{LogName='Application'; StartTime=$start} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -eq 'containerd' })
"IV_HP_CONTAINERD_EVENTS=$($ev.Count)"
foreach($e in $ev){ $m=$e.Message; if(-not $m){ $m=($e.Properties | ForEach-Object { $_.Value }) -join ' ' }; 'HP_LOG ' + ($m -replace '\r?\n',' ') }
`, start)
}

// hostProcessDumpScript lists crash dumps since start, with minidumps
// base64-encoded for the bugcheck comparison; the full memory dump is only listed.
func hostProcessDumpScript(start string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Stop'
$start=[DateTime]::Parse('%s', $null, [Globalization.DateTimeStyles]::RoundtripKind).ToLocalTime()
foreach($d in @(Get-Item C:\Windows\MEMORY.DMP -Force -ErrorAction SilentlyContinue) + @(Get-ChildItem C:\Windows\Minidump -Filter *.dmp -Force -ErrorAction SilentlyContinue)){
  if($d.LastWriteTime -lt $start){ continue }
  'HP_DUMP ' + $d.FullName + ' ' + $d.Length + ' ' + $d.LastWriteTime.ToUniversalTime().ToString('o')
  if($d.DirectoryName -eq 'C:\Windows\Minidump'){ 'HP_MINIDUMP ' + $d.Name + ' ' + [Convert]::ToBase64String([IO.File]::ReadAllBytes($d.FullName)) }
}
'IV_HP_DUMPS_LISTED=1'
`, start)
}

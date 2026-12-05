package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// The containerd Reconfigure transaction on the Windows node: switch the
// serving runtime's CRI snapshotter with kubelet stopped, then back, and
// check that a refused request stops nothing.
const (
	reconfigureTransactionPath = `C:\LabQualification\reconfigure-transaction.ps1`
	reconfigureConfigPath      = `C:\LabQualification\runtime.toml`
)

// reconfigureArgs runs the transaction under Windows PowerShell 5.1; an
// empty configPath leaves the transaction's default.
func reconfigureArgs(snapshotter, configPath string, inspect bool) []string {
	argv := []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", reconfigureTransactionPath,
		"-Mode", "Reconfigure", "-Snapshotter", snapshotter}
	if configPath != "" {
		argv = append(argv, "-ConfigPath", configPath)
	}
	if inspect {
		argv = append(argv, "-Inspect")
	}
	return argv
}

// reconfigureStateScript reports the serving runtime's process and the
// configuration's digest; a restart changes the process.
const reconfigureStateScript = `$ErrorActionPreference='Stop'
$svc=Get-CimInstance Win32_Service -Filter "Name='containerd'"
"IV_RC_STATE=$($svc.State)"
"IV_RC_PID=$($svc.ProcessId)"
"IV_RC_START=$((Get-CimInstance Win32_Process -Filter "ProcessId=$($svc.ProcessId)").CreationDate.ToUniversalTime().ToString('o'))"
"IV_RC_CONFIG_SHA256=$((Get-FileHash -LiteralPath '` + reconfigureConfigPath + `' -Algorithm SHA256).Hash.ToLowerInvariant())"
`

// reconfigureRawScript prints, verbatim, what the transaction parses: the
// PowerShell version, the service command line, the configuration, the
// runtime's config dump and its plugin list.
func reconfigureRawScript(ctr []string) string {
	return fmt.Sprintf(`$ErrorActionPreference='Continue'
$svc=Get-CimInstance Win32_Service -Filter "Name='containerd'"
'== PSVersionTable'; $PSVersionTable | Format-List | Out-String -Width 400
'== service PathName'; $svc.PathName
'== config file'; Get-Content -Raw -LiteralPath '%s'
"== config has unpack_config: $([bool](Select-String -LiteralPath '%s' -SimpleMatch 'unpack_config'))"
$exe=[regex]::Match($svc.PathName,'^"([^"]+)"|^(\S+\.exe)'); $exe=if($exe.Groups[1].Success){$exe.Groups[1].Value}else{$exe.Groups[2].Value}
'== config dump'; & $exe --config '%s' config dump 2>&1 | Out-String -Width 400
"== config dump exit $LASTEXITCODE"
'== plugins ls'; %s plugins ls 2>&1 | Out-String -Width 400
"== plugins ls exit $LASTEXITCODE"
`, reconfigureConfigPath, reconfigureConfigPath, reconfigureConfigPath, psInvocation(ctr))
}

// pluginOK reports whether `ctr plugins ls` lists TYPE ID with status ok.
func pluginOK(out, typ, id string) bool {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == typ && f[1] == id && f[len(f)-1] == "ok" {
			return true
		}
	}
	return false
}

// reconfigureServing lists the plugins a snapshotter switch must leave ok.
func reconfigureServing(snapshotter string) [][2]string {
	return [][2]string{{"io.containerd.snapshotter.v1", snapshotter}, {"io.containerd.cri.v1", "images"}, {"io.containerd.grpc.v1", "cri"}}
}

const reconfigureStopKubelet = `$ErrorActionPreference='Stop'
Stop-Service k0sworker
$deadline=(Get-Date).AddMinutes(2)
while(@(Get-CimInstance Win32_Process -Filter "Name='kubelet.exe'").Count -ne 0){ if((Get-Date) -gt $deadline){ throw 'kubelet.exe still running 2 minutes after stopping k0sworker' }; Start-Sleep -Seconds 1 }
"IV_RC_KUBELET=stopped"
`

const reconfigureStartKubelet = `$ErrorActionPreference='Stop'
Start-Service k0sworker
"IV_RC_K0SWORKER=$((Get-Service k0sworker).Status)"
`

// reconfigureCopyScript writes a modified copy of the configuration that the
// transaction must refuse, since the runtime does not serve it.
const reconfigureCopyScript = `$ErrorActionPreference='Stop'
$copy='C:\LabQualification\runtime-copy.toml'
[IO.File]::WriteAllText($copy, ([IO.File]::ReadAllText('` + reconfigureConfigPath + `') -replace "snapshotter = '(windows|cimfs)'", "snapshotter = 'bogus'"), [Text.UTF8Encoding]::new($false))
"IV_RC_COPY=$copy"
`

// reconfigureInspection is the transaction's -Inspect report.
type reconfigureInspection struct {
	Config            string `json:"config"`
	Target            string `json:"target"`
	OnTarget          bool   `json:"onTarget"`
	Snapshotter       string `json:"snapshotter"`
	UnpackSnapshotter string `json:"unpackSnapshotter"`
	UnpackDiffer      string `json:"unpackDiffer"`
}

// reconfigureResult is the last non-empty line the transaction printed.
func reconfigureResult(stdout string) string {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(stdout, "\r", "")), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func parseReconfigureInspection(stdout string) (reconfigureInspection, error) {
	var in reconfigureInspection
	err := json.Unmarshal([]byte(reconfigureResult(stdout)), &in)
	return in, err
}

// selects reports whether every snapshotter setting names s.
func (in reconfigureInspection) selects(s string) bool {
	return in.Snapshotter == s && in.UnpackSnapshotter == s && in.UnpackDiffer == s
}

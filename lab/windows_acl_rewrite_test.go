package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/appmana/labcontainers/pkg/client"
)

// aclRewriteGate selects the HNS ACL rewrite comparison instead of a gate script.
const aclRewriteGate = "acl-rewrite"

// aclChurnGate is the established-connection gate under pod churn.
const aclChurnGate = "windows-acl-churn.sh"

const aclRewriteBinary = `C:\LabQualification\hns-acl-rewrite.exe`

// aclRewriteBudget covers three methods of 400 rewrites 3 s apart, the set holds, the quiet
// baseline and the four overlap holds.
const aclRewriteBudget = 100 * time.Minute

// TestLiveWindowsACLRewriteComparison measures, on one Windows endpoint, how
// each way of rewriting its HNS ACLs disturbs an established flow, and what the
// make-before-break methods leave allowed while both rule sets are installed.
func TestLiveWindowsACLRewriteComparison(t *testing.T) {
	if os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE") != "1" {
		t.Skip("set LABCONTAINERS_WINDOWS_ACL_REWRITE=1 with the mixed-OS qualification inputs and the hns-acl-rewrite binary")
	}
	qualifyK0sWindowsNetworkMode(t, true, false, aclRewriteGate)
}

// The probes run inside hc-windows, so they share the guest's clock with
// hns-acl-rewrite on the host. Times are UTC with milliseconds.
const echoProbeScript = `$ErrorActionPreference = 'Stop'
$deadline = [DateTime]::UtcNow.AddSeconds(SECONDS)
$c = $null; $s = $null; $ok = 0; $fail = 0
$buf = New-Object byte[] 64
$msg = [Text.Encoding]::ASCII.GetBytes("ping` + "`" + `n")
function Stamp { [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
while ([DateTime]::UtcNow -lt $deadline) {
  $tick = [DateTime]::UtcNow
  try {
    if ($c -eq $null) {
      $c = New-Object Net.Sockets.TcpClient
      $ar = $c.BeginConnect('TARGET', 9001, $null, $null)
      if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { throw 'ConnectTimeout' }
      $c.EndConnect($ar); $s = $c.GetStream()
    }
    $s.Write($msg, 0, $msg.Length)
    $sent = [DateTime]::UtcNow
    $read = $s.BeginRead($buf, 0, $buf.Length, $null, $null)
    if ($read.AsyncWaitHandle.WaitOne(3000)) {
      if ($s.EndRead($read) -le 0) { throw 'EOF' }
      $ok++
    } else {
      # Missed the 3 s deadline: keep waiting on the same read, which leaves
      # the socket usable, to tell a late reply from a lost flow.
      $at = Stamp
      $outcome = 'lost'
      if ($read.AsyncWaitHandle.WaitOne(27000)) {
        if ($s.EndRead($read) -gt 0) { $outcome = 'late=' + [int]([DateTime]::UtcNow - $sent).TotalMilliseconds }
      }
      "FAIL $at TimedOut $outcome"
      $fail++
      if ($outcome -eq 'lost') { try { $c.Close() } catch {}; $c = $null }
    }
  } catch {
    $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
    $e = if ($x -is [Net.Sockets.SocketException]) { "$($x.SocketErrorCode)" } else { $x.Message -replace '\s', '' }
    "FAIL $(Stamp) $e"
    $fail++
    try { $c.Close() } catch {}
    $c = $null
  }
  $rest = 1000 - ([DateTime]::UtcNow - $tick).TotalMilliseconds
  if ($rest -gt 0) { Start-Sleep -Milliseconds ([int]$rest) }
}
"RESULT ok=$ok fail=$fail"`

// connectProbeScript tries a new connection to the varied peer every 250 ms
// with a 200 ms deadline: a blocked SYN is dropped, so it times out.
const connectProbeScript = `$ErrorActionPreference = 'Stop'
$deadline = [DateTime]::UtcNow.AddSeconds(SECONDS)
while ([DateTime]::UtcNow -lt $deadline) {
  $tick = [DateTime]::UtcNow
  $at = $tick.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
  $c = New-Object Net.Sockets.TcpClient
  $ar = $c.BeginConnect('TARGET', 9002, $null, $null)
  $ok = $false
  if ($ar.AsyncWaitHandle.WaitOne(200)) { try { $c.EndConnect($ar); $ok = $true } catch {} }
  if ($ok) { "OK $at" } else { "NO $at" }
  $c.Close()
  $rest = 250 - ([DateTime]::UtcNow - $tick).TotalMilliseconds
  if ($rest -gt 0) { Start-Sleep -Milliseconds ([int]$rest) }
}
"DONE"`

const aclRewritePolicy = `apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata:
  name: windows-acl-rewrite
spec:
  selector: app == 'hc-windows'
  order: 840
  types: [Egress]
  egress:
  - action: Allow
    protocol: TCP
    destination:
      nets: [192.0.2.1/32]
      ports: [9002]
  - action: Deny
    protocol: TCP
    destination:
      ports: [9002]
  - action: Allow
`

func installACLRewriteBinary(t *testing.T, ctx context.Context, windows *client.Node, run func(*client.Node, ...string) []byte) {
	t.Helper()
	path := os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_BINARY")
	if path == "" {
		t.Fatal("set LABCONTAINERS_WINDOWS_ACL_REWRITE_BINARY to the cross-built lab/cmd/hns-acl-rewrite executable")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(data))
	if digest != os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_SHA256") {
		t.Fatal("hns-acl-rewrite checksum mismatch")
	}
	if err := windows.Put(ctx, aclRewriteBinary, 0755, data); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(run(windows, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-FileHash '"+aclRewriteBinary+"').Hash"))); !strings.EqualFold(got, digest) {
		t.Fatalf("guest hns-acl-rewrite checksum %q, want %s", got, digest)
	}
	t.Logf("hns-acl-rewrite SHA256=%s", digest)
}

func aclRewriteMethods() ([]string, int, error) {
	// v1-changed is what Felix sends on a peer change; the setpolicy methods
	// keep the peers in HNS IP sets that the ACLs name, written through each API.
	methods := []string{"v1-changed", "setpolicy-members/v2", "setpolicy-members/v1"}
	if m := os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_METHODS"); m != "" {
		methods = strings.Split(m, ",")
	}
	count := 400
	if c := os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_COUNT"); c != "" {
		n, err := strconv.Atoi(c)
		if err != nil || n < 2 {
			return nil, 0, fmt.Errorf("LABCONTAINERS_WINDOWS_ACL_REWRITE_COUNT must be an integer of at least 2")
		}
		count = n
	}
	return methods, count, nil
}

func compareACLRewrites(t *testing.T, ctx context.Context, windows, linux *client.Node, run func(*client.Node, ...string) []byte) {
	t.Helper()
	methods, count, err := aclRewriteMethods()
	if err != nil {
		t.Fatal(err)
	}
	setArgs, err := setPolicyArgs()
	if err != nil {
		t.Fatal(err)
	}
	const interval = 3 * time.Second
	installACLRewriteBinary(t, ctx, windows, run)
	kubectl := func(args ...string) string {
		return strings.TrimSpace(string(run(linux, append([]string{"k0s", "kubectl"}, args...)...)))
	}
	backend := kubectl("get", "pod", "hc-linux", "-o", "jsonpath={.status.podIP}")
	wip := kubectl("get", "pod", "hc-windows", "-o", "jsonpath={.status.podIP}")
	kubectl("exec", "hc-linux", "--", "sh", "-ec", `command -v socat >/dev/null
for port in 9001 9002; do
  socat TCP4-LISTEN:$port,reuseaddr,fork EXEC:/bin/cat </dev/null >/tmp/acl-rewrite-$port.log 2>&1 &
  echo $! >/tmp/acl-rewrite-$port.pid
done`)
	defer func() {
		cctx, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		linux.Commands().Exec(cctx, "k0s", "kubectl", "delete", "globalnetworkpolicies.crd.projectcalico.org", "windows-acl-rewrite", "--ignore-not-found")
		linux.Commands().Exec(cctx, "k0s", "kubectl", "exec", "hc-linux", "--", "sh", "-c", `for f in /tmp/acl-rewrite-*.pid; do kill "$(cat "$f")"; rm -f "$f"; done`)
	}()
	if out, err := linux.Commands().Pipe(ctx, strings.NewReader(aclRewritePolicy), "k0s", "kubectl", "create", "-f", "-"); err != nil {
		t.Fatalf("policy: %s: %v", out, err)
	}

	// probe runs a PowerShell probe in hc-windows for the given seconds.
	probe := func(script string, seconds int) (chan string, chan error, context.CancelFunc) {
		out, errs := make(chan string, 1), make(chan error, 1)
		body := strings.ReplaceAll(strings.ReplaceAll(script, "TARGET", backend), "SECONDS", strconv.Itoa(seconds))
		pctx, cancel := context.WithTimeout(ctx, time.Duration(seconds)*time.Second+2*time.Minute)
		go func() {
			defer cancel()
			b, err := linux.Commands().Exec(pctx, "k0s", "kubectl", "exec", "hc-windows", "--", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", body)
			out <- string(b)
			errs <- err
		}()
		return out, errs, cancel
	}
	harness := func(timeout time.Duration, args ...string) (string, error) {
		hctx, done := context.WithTimeout(ctx, timeout)
		defer done()
		b, err := windows.Commands().Exec(hctx, append([]string{aclRewriteBinary, "-ip", wip, "-vary-port", "9002", "-vary-address", backend + "/32"}, args...)...)
		return string(b), err
	}

	// Felix programs the policy asynchronously: wait until the varied peer is
	// denied on 9002 and the probe flow on 9001 still connects.
	deadline := time.Now().Add(2 * time.Minute)
	for {
		out, errs, cancel := probe(connectProbeScript, 2)
		o, err := <-out, <-errs
		cancel()
		if err == nil && strings.Contains(o, "NO ") && !strings.Contains(o, "OK ") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("windows-acl-rewrite policy did not deny hc-linux:9002 from hc-windows: %s %v", o, err)
		}
		time.Sleep(2 * time.Second)
	}

	regDump := run(windows, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		`$v=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; "OS_BUILD=$($v.CurrentBuild).$($v.UBR)"; foreach($p in 'HKLM:\SYSTEM\CurrentControlSet\Services\hns\State','HKLM:\SYSTEM\CurrentControlSet\Services\VfpExt\Parameters'){ if(Test-Path $p){ "REG_PATH=$p"; (Get-ItemProperty $p).PSObject.Properties | Where-Object {$_.Name -notlike 'PS*'} | Sort-Object Name | ForEach-Object {"  $($_.Name)=$($_.Value)"} } }`)
	t.Logf("== Windows OS & HNS/VFP registry\n%s", regDump)

	diagOut, diagErr := harness(time.Minute, "-method", "setpolicy-diagnose")
	t.Logf("== setpolicy-diagnose (err=%v)\n%s", diagErr, diagOut)

	if strings.Contains(diagOut, "case=v4_policytype_bare add=OK") {
		const ingressListenScript = `$ErrorActionPreference = 'Stop'
$l = [Net.Sockets.TcpListener]::new([IPAddress]::Any, 9003)
$l.Start()
$deadline = [DateTime]::UtcNow.AddSeconds(95)
try {
  while ([DateTime]::UtcNow -lt $deadline) {
    if ($l.Pending()) { $c = $l.AcceptTcpClient(); $c.Close() } else { Start-Sleep -Milliseconds 20 }
  }
} finally { $l.Stop() }
"LISTEN_DONE"`
		listenDone := make(chan string, 1)
		lctx, cancelListen := context.WithTimeout(ctx, 2*time.Minute)
		go func() {
			defer cancelListen()
			b, _ := linux.Commands().Exec(lctx, "k0s", "kubectl", "exec", "hc-windows", "--", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ingressListenScript)
			listenDone <- string(b)
		}()
		time.Sleep(2 * time.Second)
		linuxConnectScript := fmt.Sprintf(`python3 -c '
import datetime, socket, time
end = time.time() + 34
while time.time() < end:
    t0 = time.time()
    at = datetime.datetime.now(datetime.timezone.utc).strftime("%%Y-%%m-%%dT%%H:%%M:%%S.%%f")[:-3] + "Z"
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.2)
    try:
        s.connect((%q, 9003))
        print("OK", at, flush=True)
    except Exception:
        print("NO", at, flush=True)
    finally:
        s.close()
    rest = 0.25 - (time.time() - t0)
    if rest > 0:
        time.sleep(rest)
'`, wip)
		for _, field := range []string{"LocalAddresses", "RemoteAddresses"} {
			ictx, icancel := context.WithTimeout(ctx, 45*time.Second)
			iout := make(chan string, 1)
			go func() {
				defer icancel()
				b, _ := linux.Commands().Exec(ictx, "k0s", "kubectl", "exec", "hc-linux", "--", "sh", "-c", linuxConnectScript)
				iout <- string(b)
			}()
			time.Sleep(time.Second)
			ih, ierr := harness(45*time.Second, "-method", "setpolicy-ingress/"+field, "-ingress-port", "9003", "-hold", "8s")
			if ierr != nil {
				icancel()
			}
			attempts := <-iout
			icancel()
			r, cerr := classifyOverlap(ih, attempts, 200*time.Millisecond)
			t.Logf("== setpolicy-ingress/%s (herr=%v cerr=%v) phases=%+v\n%s\n-- attempts:\n%s", field, ierr, cerr, r, ih, attempts)
		}
		cancelListen()
		<-listenDone
	}

	quietOut, quietErr, cancelQuiet := probe(echoProbeScript, 60)
	quiet, err := parseEchoProbe(<-quietOut)
	e := <-quietErr
	cancelQuiet()
	if e != nil || err != nil {
		t.Fatalf("quiet probe: %v %v", e, err)
	}
	if quiet.Fail != 0 {
		t.Fatalf("established connections failed without rewrites (%+v); the lab is not a valid baseline", quiet)
	}

	var report []string
	succeeded := map[string]bool{}
	for _, method := range methods {
		if strings.HasPrefix(method, "setpolicy-members-v4/") && succeeded[strings.Replace(method, "setpolicy-members-v4/", "setpolicy-members/", 1)] {
			t.Logf("skipping %s because dual-stack %s already succeeded", method, strings.Replace(method, "-v4/", "/", 1))
			continue
		}
		seconds := int((time.Duration(count)*interval)/time.Second) + 20
		out, errs, cancel := probe(echoProbeScript, seconds)
		time.Sleep(5 * time.Second)
		args := []string{"-method", method, "-count", strconv.Itoa(count), "-interval", interval.String()}
		if setPolicyHoldFor(method) != "" {
			args = append(args, setArgs...)
		}
		h, herr := harness(time.Duration(count)*interval+2*time.Minute, args...)
		if herr != nil {
			cancel()
		}
		probeOut := <-out
		p, perr := parseEchoProbe(probeOut)
		if e := <-errs; e != nil {
			perr = e
		}
		cancel()
		t.Logf("== %s harness\n%s", method, h)
		t.Logf("== %s probe\n%s", method, probeOut)
		if herr != nil || perr != nil {
			t.Errorf("%s: harness %v, probe %v", method, herr, perr)
			continue
		}
		rewrites, err := parseRewrites(h)
		if err != nil || len(rewrites) != count {
			t.Errorf("%s: %d of %d rewrites: %v", method, len(rewrites), count, err)
			continue
		}
		succeeded[method] = true
		line := fmt.Sprintf("%s rewrites=%d probe_ok=%d failures=%d late=%d late_max=%s lost=%d reset=%d",
			method, len(rewrites), p.OK, p.Fail, p.Late, p.LateMax, p.Lost, p.Reset)
		ws := leakWindows(rewrites)
		placements := make([]string, 0, len(ws))
		for placement := range ws {
			placements = append(placements, placement)
		}
		sort.Strings(placements)
		for _, placement := range placements {
			w := ws[placement]
			line += fmt.Sprintf(" removal_window[%s]=n:%d,min:%s,median:%s,max:%s,leaked:%s",
				placement, w.N, w.Min, w.Median, w.Max, strings.Join(w.Leaked, "+"))
		}
		report = append(report, line)
	}

	// The set methods count only if the sets enforce membership: the peer is
	// denied before it joins, allowed while a member and denied once it leaves.
	const setHold = 15 * time.Second
	for _, method := range methods {
		if !succeeded[method] {
			continue
		}
		hold := setPolicyHoldFor(method)
		if hold == "" {
			continue
		}
		seconds := int((4*setHold)/time.Second) + 20
		out, errs, cancel := probe(connectProbeScript, seconds)
		time.Sleep(3 * time.Second)
		h, herr := harness(4*setHold+2*time.Minute, append([]string{"-method", hold, "-hold", setHold.String()}, setArgs...)...)
		if herr != nil {
			cancel()
		}
		attempts, perr := <-out, <-errs
		cancel()
		t.Logf("== %s\n%s", hold, h)
		t.Logf("== %s probe\n%s", hold, attempts)
		if herr != nil || perr != nil {
			t.Errorf("%s: harness %v, probe %v", hold, herr, perr)
			continue
		}
		r, err := classifyOverlap(h, attempts, 200*time.Millisecond)
		if err == nil {
			err = setPolicyHoldControl(r)
		}
		if err != nil {
			t.Errorf("%s: %v", hold, err)
			continue
		}
		report = append(report, fmt.Sprintf("%s without=%d/%d with=%d/%d without_again=%d/%d (ok/attempts)",
			hold, r["old"].OK, r["old"].OK+r["old"].No, r["overlap"].OK, r["overlap"].OK+r["overlap"].No, r["new"].OK, r["new"].OK+r["new"].No))
	}

	// What a make-before-break overlap allows: hold both sets installed and
	// try new connections to the varied peer in each phase.
	if slices.Contains(methods, "v2-add-remove") || slices.Contains(methods, "v2-additions-only") || os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_OVERLAP") == "1" {
		const hold = 15 * time.Second
		for _, from := range []string{"removal", "addition"} {
			for _, placement := range []string{"ahead", "behind"} {
				seconds := int((4*hold)/time.Second) + 20
				out, errs, cancel := probe(connectProbeScript, seconds)
				time.Sleep(3 * time.Second)
				h, herr := harness(4*hold+2*time.Minute, "-method", "overlap-hold", "-from", from, "-placement", placement, "-hold", hold.String())
				if herr != nil {
					cancel()
				}
				attempts, perr := <-out, <-errs
				cancel()
				t.Logf("== overlap-hold from=%s placement=%s\n%s", from, placement, h)
				t.Logf("== overlap-hold from=%s placement=%s probe\n%s", from, placement, attempts)
				if herr != nil || perr != nil {
					t.Errorf("overlap-hold %s %s: harness %v, probe %v", from, placement, herr, perr)
					continue
				}
				r, err := classifyOverlap(h, attempts, 200*time.Millisecond)
				if err != nil {
					t.Errorf("overlap-hold %s %s: %v", from, placement, err)
					continue
				}
				// The old and new phases are the controls: the set that allows the
				// peer must let every attempt through, the other must block all.
				allowed, denied := r["old"], r["new"]
				if from == "addition" {
					allowed, denied = r["new"], r["old"]
				}
				if allowed.OK == 0 || allowed.No != 0 || denied.OK != 0 || denied.No == 0 {
					t.Errorf("overlap-hold %s %s: control phases did not hold (%+v)", from, placement, r)
					continue
				}
				report = append(report, fmt.Sprintf("overlap-hold from=%s placement=%s old=%d/%d overlap=%d/%d new=%d/%d (ok/attempts)",
					from, placement, r["old"].OK, r["old"].OK+r["old"].No, r["overlap"].OK, r["overlap"].OK+r["overlap"].No, r["new"].OK, r["new"].OK+r["new"].No))
			}
		}
	}
	for _, line := range report {
		t.Logf("ACL_REWRITE_COMPARISON %s", line)
	}
}

// productionIPCooldownSeconds is the production IPAMConfig ipCooldownSeconds.
// The churn gate runs with it so released addresses stay in cooldown and the
// IPAM step exercises their reclaim.
const productionIPCooldownSeconds = 5

func setProductionIPCooldown(t *testing.T, ctx context.Context, linux *client.Node, run func(*client.Node, ...string) []byte) {
	t.Helper()
	// Stock k0s ships older Calico IPAM CRDs without ipCooldownSeconds or
	// releasedAt; apply the Calico 3.33 IPAM CRDs first (matching production
	// GitOps) so the API server preserves both fields.
	for _, name := range []string{
		"crd.projectcalico.org_ipamconfigs.yaml",
		"crd.projectcalico.org_ipamblocks.yaml",
	} {
		crd, err := os.ReadFile("../sources/calico/libcalico-go/config/crd/" + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		guestPath := "/tmp/" + name
		if err := linux.Put(ctx, guestPath, 0644, crd); err != nil {
			t.Fatalf("stage %s: %v", name, err)
		}
		run(linux, "k0s", "kubectl", "apply", "-f", guestPath)
	}
	run(linux, "k0s", "kubectl", "patch", "ipamconfigs.crd.projectcalico.org", "default", "--type=merge",
		"-p", fmt.Sprintf(`{"spec":{"ipCooldownSeconds":%d}}`, productionIPCooldownSeconds))
	got := strings.TrimSpace(string(run(linux, "k0s", "kubectl", "get", "ipamconfigs.crd.projectcalico.org", "default", "-o", "jsonpath={.spec.ipCooldownSeconds}")))
	if got != strconv.Itoa(productionIPCooldownSeconds) {
		t.Fatalf("ipCooldownSeconds after patch = %q, want %d", got, productionIPCooldownSeconds)
	}
}

// enableWindowsFelixDebug turns the Windows node's Felix to debug level,
// which logs every rule of every ACL write, and waits until it does.
func enableWindowsFelixDebug(t *testing.T, ctx context.Context, linux *client.Node) {
	t.Helper()
	const config = `apiVersion: crd.projectcalico.org/v1
kind: FelixConfiguration
metadata:
  name: node.windows
spec:
  logSeverityScreen: Debug
`
	since := time.Now().Add(-time.Second)
	if out, err := linux.Commands().Pipe(ctx, strings.NewReader(config), "k0s", "kubectl", "apply", "-f", "-"); err != nil {
		t.Fatalf("felix debug: %s: %v", out, err)
	}
	deadline := time.Now().Add(3 * time.Minute)
	for {
		lctx, done := context.WithTimeout(ctx, time.Minute)
		logs, err := linux.Commands().Exec(lctx, "k0s", "kubectl", "-n", "kube-system", "logs", "ds/calico-node-windows", "-c", "felix",
			"--since-time="+since.UTC().Format(time.RFC3339))
		ready, rerr := linux.Commands().Exec(lctx, "k0s", "kubectl", "-n", "kube-system", "get", "pods", "-l", "k8s-app=calico-node-windows",
			"-o", `jsonpath={.items[0].status.containerStatuses[?(@.name=="felix")].ready}`)
		done()
		if err == nil && rerr == nil && strings.Contains(string(logs), "[DEBUG]") && strings.TrimSpace(string(ready)) == "true" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("Windows Felix did not log at debug level within 3 minutes: %v %v", err, rerr)
		}
		time.Sleep(5 * time.Second)
	}
}

// followWindowsFelix streams the Windows Felix log into a guest file from now
// until stop is called. At debug level the container log rotates within
// minutes, so a single "kubectl logs" afterwards would return only the newest
// file.
func followWindowsFelix(ctx context.Context, linux *client.Node) (stop func() ([]byte, error), err error) {
	const path = "/tmp/felix-windows-follow.log"
	since := time.Now().Add(-time.Second).UTC().Format(time.RFC3339)
	pid, err := linux.Commands().Exec(ctx, "bash", "-c",
		"nohup k0s kubectl -n kube-system logs -f ds/calico-node-windows -c felix --since-time="+since+" >"+path+" 2>&1 </dev/null & echo $!")
	if err != nil {
		return nil, fmt.Errorf("start felix log follow: %w", err)
	}
	return func() ([]byte, error) {
		time.Sleep(5 * time.Second)
		if _, err := linux.Commands().Exec(ctx, "kill", strings.TrimSpace(string(pid))); err != nil {
			return nil, fmt.Errorf("felix log follow ended before the gate did: %w", err)
		}
		return linux.Commands().Exec(ctx, "cat", path)
	}, nil
}

// reportFelixWrites classifies the ACL writes Windows Felix issued per
// workload in the churn gate's quiet and churn phases: changes, reorders
// (same rules, addresses in another order) and byte-identical repeats, with
// the gaps between a workload's consecutive writes. The log must cover the
// whole gate; the first and last captured writes are reported against the
// phase bounds.
func reportFelixWrites(t *testing.T, gateOut, logs []byte) {
	t.Helper()
	classes, err := classifyFelixWrites(string(gateOut), string(logs))
	if err != nil {
		t.Errorf("classify Felix ACL writes: %v", err)
		return
	}
	for _, phase := range []string{"quiet", "churn"} {
		workloads := make([]string, 0, len(classes[phase]))
		for w := range classes[phase] {
			workloads = append(workloads, w)
		}
		sort.Strings(workloads)
		for _, w := range workloads {
			c := classes[phase][w]
			within := map[time.Duration]int{}
			for _, g := range c.Gaps {
				for _, b := range []time.Duration{100 * time.Millisecond, 500 * time.Millisecond, time.Second, 2 * time.Second} {
					if g <= b {
						within[b]++
					}
				}
			}
			gaps := append([]time.Duration(nil), c.Gaps...)
			sort.Slice(gaps, func(i, j int) bool { return gaps[i] < gaps[j] })
			median := time.Duration(0)
			if len(gaps) > 0 {
				median = gaps[len(gaps)/2]
			}
			t.Logf("FELIX_ACL_WRITES phase=%s workload=%s writes=%d changes=%d reorders=%d repeats=%d gaps=%d gap_le_100ms=%d gap_le_500ms=%d gap_le_1s=%d gap_le_2s=%d gap_median=%s",
				phase, w, c.Writes, c.Changes, c.Reorders, c.Repeats, len(c.Gaps), within[100*time.Millisecond], within[500*time.Millisecond], within[time.Second], within[2*time.Second], median)
			t.Logf("FELIX_ACL_WRITE_GAPS phase=%s workload=%s %v", phase, w, c.Gaps)
		}
	}
	setUpdates, serr := countFelixSetPolicyUpdates(string(gateOut), string(logs))
	if serr != nil {
		t.Errorf("count Felix SetPolicy updates: %v", serr)
		return
	}
	for _, phase := range []string{"quiet", "churn"} {
		t.Logf("FELIX_SETPOLICY_UPDATES phase=%s updates=%d", phase, setUpdates[phase])
	}
	if setUpdates["churn"] > 0 {
		if writes := classes["churn"]["default/hc-windows"].Writes; writes != 0 {
			t.Errorf("Felix updated HCN SetPolicies %d times in churn phase but also issued %d endpoint ACL writes to hc-windows (want 0)", setUpdates["churn"], writes)
		}
	} else if classes["churn"]["default/hc-windows"].Writes == 0 {
		t.Errorf("no Felix SetPolicy update or ACL write to hc-windows was captured in the churn phase; the count is not evidence")
	}
}

// verifyChurnIPAMLeftovers runs after the churn gate: no churned pod may leave
// an orphan allocation, and every address left in cooldown must be reclaimed,
// by the next assignment on its block or by kube-controllers' cold-IP GC,
// within ipCooldownSeconds plus the kube-controllers IPAM sync period.
func verifyChurnIPAMLeftovers(t *testing.T, ctx context.Context, linux *client.Node, run func(*client.Node, ...string) []byte) {
	t.Helper()
	kubectl := func(args ...string) []byte {
		return run(linux, append([]string{"k0s", "kubectl"}, args...)...)
	}
	kubectl("wait", "--for=delete", "namespace/acl-churn", "--timeout=100s")
	blocks := kubectl("get", "ipamblocks.crd.projectcalico.org", "-o", "json")
	left, err := classifyIPAMBlocks(blocks)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("IPAM after churn: %d orphan(s) %v, %d cooldown entr(ies)", len(left.Orphans), left.Orphans, len(left.Cooldown))
	if len(left.Orphans) != 0 {
		t.Errorf("churn left orphan allocations with neither a handle nor releasedAt: %v", left.Orphans)
	}
	type calicoConfigs struct {
		Items []struct {
			Metadata struct{ Name string } `json:"metadata"`
			Spec     struct {
				IPCooldownSeconds int `json:"ipCooldownSeconds"`
			} `json:"spec"`
			Status struct {
				RunningConfig struct {
					Controllers struct {
						Node struct {
							LeakGracePeriod string `json:"leakGracePeriod"`
						} `json:"node"`
					} `json:"controllers"`
				} `json:"runningConfig"`
			} `json:"status"`
		} `json:"items"`
	}
	cooldown, leak := 0, ""
	var ipamConfigs, kubeControllers calicoConfigs
	if err := json.Unmarshal(kubectl("get", "ipamconfigs.crd.projectcalico.org", "-o", "json"), &ipamConfigs); err != nil {
		t.Fatal(err)
	}
	for _, c := range ipamConfigs.Items {
		if c.Metadata.Name == "default" {
			cooldown = c.Spec.IPCooldownSeconds
		}
	}
	if err := json.Unmarshal(kubectl("get", "kubecontrollersconfigurations.crd.projectcalico.org", "-o", "json"), &kubeControllers); err != nil {
		t.Fatal(err)
	}
	for _, c := range kubeControllers.Items {
		if c.Metadata.Name == "default" {
			leak = c.Status.RunningConfig.Controllers.Node.LeakGracePeriod
		}
	}
	if cooldown != productionIPCooldownSeconds {
		t.Errorf("lab ipCooldownSeconds is %d after the gate, want production's %d", cooldown, productionIPCooldownSeconds)
	}
	bound, err := ipamGCBound(cooldown, leak)
	if err != nil {
		t.Fatal(err)
	}
	if len(left.Cooldown) == 0 {
		t.Log("IPAM after churn: no address in cooldown to reclaim")
		return
	}
	latest := left.Cooldown[0].ReleasedAt
	for _, e := range left.Cooldown {
		if e.ReleasedAt.After(latest) {
			latest = e.ReleasedAt
		}
	}
	// The next assignment on a churned block: one pod on the node the first
	// cooldown entry's block is affine to, once its cooldown has passed.
	node := strings.TrimPrefix(left.Cooldown[0].Affinity, "host:")
	if wait := time.Until(latest.Add(time.Duration(cooldown)*time.Second + time.Second)); wait > 0 {
		time.Sleep(wait)
	}
	image := strings.TrimSpace(string(kubectl("get", "pod", "hc-linux", "-o", "jsonpath={.spec.containers[0].image}")))
	kubectl("run", "ipam-reclaim", "--image="+image, "--restart=Never",
		`--overrides={"spec":{"nodeName":"`+node+`"}}`, "--command", "--", "sleep", "3600")
	defer func() {
		cctx, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		linux.Commands().Exec(cctx, "k0s", "kubectl", "delete", "pod", "ipam-reclaim", "--wait=false")
	}()
	kubectl("wait", "--for=condition=Ready", "pod/ipam-reclaim", "--timeout=100s")
	after := kubectl("get", "ipamblocks.crd.projectcalico.org", "-o", "json")
	still, err := unreclaimed(left.Cooldown, after)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("IPAM after the next assignment on %s (pod IP %s): %d of %d cooldown entr(ies) unreclaimed %v",
		node, strings.TrimSpace(string(kubectl("get", "pod", "ipam-reclaim", "-o", "jsonpath={.status.podIP}"))),
		len(still), len(left.Cooldown), still)
	// The rest is kube-controllers' backstop. 30 s on top of the bound covers
	// the API round trips between the GC's write and this read.
	until := latest.Add(bound + 30*time.Second)
	for len(still) != 0 && time.Now().Before(until) {
		time.Sleep(5 * time.Second)
		if still, err = unreclaimed(still, kubectl("get", "ipamblocks.crd.projectcalico.org", "-o", "json")); err != nil {
			t.Fatal(err)
		}
	}
	if len(still) != 0 {
		t.Errorf("cooldown entries not reclaimed within %s of their release (ipCooldownSeconds=%d, leakGracePeriod=%q): %v", bound, cooldown, leak, still)
	}
	final, err := classifyIPAMBlocks(kubectl("get", "ipamblocks.crd.projectcalico.org", "-o", "json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(final.Orphans) != 0 {
		t.Errorf("orphan allocations after reclamation: %v", final.Orphans)
	}
}

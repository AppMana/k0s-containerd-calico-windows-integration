#!/usr/bin/env bash
# Runs on the Linux controller inside the mixed-OS lab.
#
# Felix on Windows writes IP set members into each endpoint's HNS ACLs. A
# policy whose destination is a namespace's pods therefore rewrites the ACLs
# of every selected Windows endpoint whenever a pod in that namespace starts or
# stops. This gate holds established TCP connections open from the Windows pod
# while that happens and fails if any of them stalls or resets.
set -euo pipefail
phase_seconds=${ACL_CHURN_PHASE_SECONDS:-180}
churn_interval=${ACL_CHURN_INTERVAL_SECONDS:-4}
policy=windows-acl-churn
svc=svc-hc-linux-echo
backend=$(kubectl get pod hc-linux -o jsonpath='{.status.podIP}')

finish() {
  kubectl delete globalnetworkpolicies.crd.projectcalico.org "$policy" --ignore-not-found
  kubectl delete namespace acl-churn --ignore-not-found --wait=false
  kubectl delete svc "$svc" --ignore-not-found
  kubectl exec hc-linux -- sh -c '[ -f /tmp/acl-churn-echo.pid ] && kill "$(cat /tmp/acl-churn-echo.pid)"; rm -f /tmp/acl-churn-echo.pid' || true
}
trap finish EXIT

kubectl exec hc-linux -- sh -ec '
  command -v socat >/dev/null
  socat TCP4-LISTEN:9000,reuseaddr,fork EXEC:/bin/cat </dev/null >/tmp/acl-churn-echo.log 2>&1 &
  echo $! >/tmp/acl-churn-echo.pid'
cat <<YAML | kubectl create -f -
apiVersion: v1
kind: Service
metadata:
  name: $svc
spec:
  selector: {app: hc-linux}
  ports:
  - {name: echo, port: 9000, targetPort: 9000, protocol: TCP}
---
apiVersion: v1
kind: Namespace
metadata:
  name: acl-churn
---
apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata:
  name: $policy
spec:
  selector: app == 'hc-windows'
  order: 850
  types: [Egress]
  egress:
  - action: Allow
    protocol: TCP
    destination:
      namespaceSelector: kubernetes.io/metadata.name == 'acl-churn'
      ports: [9000]
  - action: Allow
YAML
vip=$(kubectl get svc "$svc" -o jsonpath='{.spec.clusterIP}')
# Windows kube-proxy programs a new Service asynchronously; the baseline starts
# only once both targets accept a connection.
for target in "$backend" "$vip"; do
  kubectl exec hc-windows -- powershell.exe -NoProfile -NonInteractive -Command "
    \$deadline = [DateTime]::UtcNow.AddSeconds(60)
    while (\$true) {
      try { \$c = New-Object Net.Sockets.TcpClient; \$c.Connect('$target', 9000); \$c.Close(); break }
      catch { if ([DateTime]::UtcNow -gt \$deadline) { throw } ; Start-Sleep -Milliseconds 500 }
    }"
done

# One persistent connection per target, one round trip per second, 3 s read
# deadline. A failure line carries the UTC time and the socket error.
probe_script=$(cat <<'POWERSHELL'
$ErrorActionPreference = 'Stop'
$deadline = [DateTime]::UtcNow.AddSeconds(SECONDS)
$c = $null; $s = $null; $ok = 0; $fail = 0
$buf = New-Object byte[] 64
$msg = [Text.Encoding]::ASCII.GetBytes("ping`n")
while ([DateTime]::UtcNow -lt $deadline) {
  $tick = [DateTime]::UtcNow
  try {
    if ($c -eq $null) {
      $c = New-Object Net.Sockets.TcpClient
      $ar = $c.BeginConnect('TARGET', 9000, $null, $null)
      if (-not $ar.AsyncWaitHandle.WaitOne(3000)) { throw 'ConnectTimeout' }
      $c.EndConnect($ar); $s = $c.GetStream(); $s.ReadTimeout = 3000
    }
    $s.Write($msg, 0, $msg.Length)
    if ($s.Read($buf, 0, $buf.Length) -le 0) { throw 'EOF' }
    $ok++
  } catch {
    $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
    $e = if ($x -is [Net.Sockets.SocketException]) { "$($x.SocketErrorCode)" } else { $x.Message }
    "FAIL $([DateTime]::UtcNow.ToString('HH:mm:ss.fff')) $e"
    $fail++
    try { $c.Close() } catch {}
    $c = $null
  }
  $rest = 1000 - ([DateTime]::UtcNow - $tick).TotalMilliseconds
  if ($rest -gt 0) { Start-Sleep -Milliseconds ([int]$rest) }
}
"RESULT ok=$ok fail=$fail"
POWERSHELL
)
run_probes() {
  local label=$1 pids=()
  for target in "$backend" "$vip"; do
    local script=${probe_script//TARGET/$target}
    kubectl exec hc-windows -- powershell.exe -NoProfile -NonInteractive -Command "${script//SECONDS/$phase_seconds}" \
      >"/tmp/acl-churn-$label-$target.log" 2>&1 &
    pids+=($!)
  done
  if [[ $label == churn ]]; then
    local end=$((SECONDS + phase_seconds)) n=0
    while ((SECONDS < end)); do
      n=$((n + 1))
      kubectl -n acl-churn run "churn-$n" --image="$(kubectl get pod hc-linux -o jsonpath='{.spec.containers[0].image}')" \
        --restart=Never --overrides='{"spec":{"nodeSelector":{"kubernetes.io/os":"linux"}}}' --command -- sleep 2 >/dev/null
      sleep "$churn_interval"
      kubectl -n acl-churn delete pod "churn-$n" --wait=false >/dev/null
    done
    echo "churn pods created: $n"
  fi
  for pid in "${pids[@]}"; do wait "$pid"; done
  failures=0
  for target in "$backend" "$vip"; do
    echo "== $label $target"
    cat "/tmp/acl-churn-$label-$target.log"
    f=$(grep -c '^FAIL' "/tmp/acl-churn-$label-$target.log" || true)
    grep -q '^RESULT' "/tmp/acl-churn-$label-$target.log" || { echo "probe did not finish" >&2; exit 1; }
    failures=$((failures + f))
  done
  echo "$label failures: $failures"
}

# PHASE lines bound the phases for counting Felix's ACL writes afterwards.
phase() { echo "PHASE $1 $(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"; }
phase quiet
run_probes quiet
quiet_failures=$failures
phase churn
run_probes churn
churn_failures=$failures
phase end
if ((quiet_failures != 0)); then
  echo "established connections failed without churn; the lab is not a valid baseline" >&2
  exit 1
fi
if ((churn_failures != 0)); then
  echo "IP set churn broke $churn_failures established-connection round trips" >&2
  exit 1
fi
echo WINDOWS_ACL_CHURN_OK

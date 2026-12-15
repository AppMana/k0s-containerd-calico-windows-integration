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
  kubectl label pod hc-linux acl-peer- acl-svc- --ignore-not-found >/dev/null 2>&1 || true
  kubectl delete globalnetworkpolicies.crd.projectcalico.org "$policy" --ignore-not-found
  kubectl delete namespace acl-churn --ignore-not-found --wait=false
  kubectl delete svc "$svc" svc-hc-linux-svcpeer --ignore-not-found
  kubectl exec hc-linux -- sh -c 'for p in /tmp/acl-churn-echo.pid /tmp/acl-churn-9004.pid; do [ -f "$p" ] && kill "$(cat "$p")" || true; rm -f "$p"; done' || true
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
# Separate phase markers from pre/post policy mutations by 5 s to absorb any
# Linux-vs-Windows VM guest clock offset.
phase() { echo "PHASE $1 $(date -u +%Y-%m-%dT%H:%M:%S.%3NZ)"; }
sleep 5
phase quiet
run_probes quiet
quiet_failures=$failures
phase churn
run_probes churn
churn_failures=$failures
sleep 5
phase end
sleep 5
if ((quiet_failures != 0)); then
  echo "established connections failed without churn; the lab is not a valid baseline" >&2
  exit 1
fi
if ((churn_failures != 0)); then
  echo "IP set churn broke $churn_failures established-connection round trips" >&2
  exit 1
fi

# Verify live HCN SetPolicy VFP enforcement across dynamic Egress selector,
# Ingress selector, empty IP sets, and services: (DstIpPortSetIds) peers.
win_ip=$(kubectl get pod hc-windows -o jsonpath='{.status.podIP}')
kubectl exec hc-linux -- sh -ec '
  socat TCP4-LISTEN:9004,reuseaddr,fork EXEC:/bin/cat </dev/null >/tmp/acl-churn-9004.log 2>&1 &
  echo $! >/tmp/acl-churn-9004.pid'

kubectl exec hc-windows -- powershell.exe -NoProfile -NonInteractive -Command '
  $l = [Net.Sockets.TcpListener]::new([IPAddress]::Any, 9005)
  $l.Start()
  $deadline = [DateTime]::UtcNow.AddSeconds(75)
  try {
    while ([DateTime]::UtcNow -lt $deadline) {
      if ($l.Pending()) { $c = $l.AcceptTcpClient(); $c.Close() } else { Start-Sleep -Milliseconds 25 }
    }
  } finally { $l.Stop() }
' >/tmp/acl-churn-win9005.log 2>&1 &
win_listen_pid=$!

win_try_9004() {
  kubectl exec hc-windows -- powershell.exe -NoProfile -NonInteractive -Command "
    \$c = New-Object Net.Sockets.TcpClient
    try {
      \$ar = \$c.BeginConnect('$backend', 9004, \$null, \$null)
      if (\$ar.AsyncWaitHandle.WaitOne(800)) { \$c.EndConnect(\$ar); 'ALLOW' } else { 'DENY' }
    } catch { 'DENY' } finally { \$c.Close() }" | tr -d '\r\n'
}

linux_try_9005() {
  kubectl exec hc-linux -- python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(0.8)
try:
    s.connect(('$win_ip', 9005))
    print('ALLOW', end='')
except Exception:
    print('DENY', end='')
finally:
    s.close()
"
}

wait_expect() {
  local desc=$1 fn=$2 want=$3 got=""
  for _ in $(seq 1 25); do
    got=$($fn)
    if [[ $got == "$want" ]]; then
      echo "ENFORCE_OK $desc=$got"
      return 0
    fi
    sleep 0.5
  done
  echo "ENFORCE_FAIL $desc got=$got want=$want" >&2
  exit 1
}

cat <<YAML | kubectl apply -f -
apiVersion: v1
kind: Service
metadata:
  name: svc-hc-linux-svcpeer
spec:
  selector: {acl-svc: allow}
  ports:
  - {name: peer, port: 9004, targetPort: 9004, protocol: TCP}
---
apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata:
  name: $policy
spec:
  selector: app == 'hc-windows'
  order: 850
  types: [Ingress, Egress]
  ingress:
  - action: Allow
    protocol: TCP
    source:
      selector: acl-peer == 'allow-ingress'
    destination:
      ports: [9005]
  - action: Deny
    protocol: TCP
    destination:
      ports: [9005]
  - action: Allow
  egress:
  - action: Allow
    protocol: TCP
    destination:
      selector: acl-peer == 'allow-egress'
      ports: [9004]
  - action: Allow
    destination:
      services:
        name: svc-hc-linux-svcpeer
        namespace: default
  - action: Deny
    protocol: TCP
    destination:
      ports: [9004]
  - action: Allow
YAML

wait_expect "egress_empty_deny" win_try_9004 DENY
kubectl label pod hc-linux acl-peer=allow-egress --overwrite >/dev/null
wait_expect "egress_selector_allow" win_try_9004 ALLOW
kubectl label pod hc-linux acl-peer- >/dev/null
wait_expect "egress_selector_revoke_deny" win_try_9004 DENY

wait_expect "ingress_empty_deny" linux_try_9005 DENY
kubectl label pod hc-linux acl-peer=allow-ingress --overwrite >/dev/null
wait_expect "ingress_selector_allow" linux_try_9005 ALLOW
kubectl label pod hc-linux acl-peer- >/dev/null
wait_expect "ingress_selector_revoke_deny" linux_try_9005 DENY

kubectl label pod hc-linux acl-svc=allow --overwrite >/dev/null
wait_expect "egress_services_allow" win_try_9004 ALLOW
kubectl label pod hc-linux acl-svc- >/dev/null
wait_expect "egress_services_revoke_deny" win_try_9004 DENY

kill "$win_listen_pid" >/dev/null 2>&1 || true
echo WINDOWS_ACL_CHURN_OK

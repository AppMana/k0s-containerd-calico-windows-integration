#!/usr/bin/env bash
# Runs on the Linux controller inside the mixed-OS lab.
set -euo pipefail
svc=svc-hc-linux-v4
vip=$(kubectl get svc "$svc" -o jsonpath='{.spec.clusterIP}')
backend=$(kubectl get pod hc-linux -o jsonpath='{.status.podIP}')
probe() {
  kubectl exec hc-windows -- curl.exe --silent --show-error --fail --connect-timeout 2 --max-time 3 "http://$1:${2:-8080}/"
}
expect_ok() {
  for attempt in $(seq 1 15); do
    if [[ "$(probe "$@")" == 'ok linux' ]]; then return 0; fi
    sleep 1
  done
  echo "Expected the Windows pod to reach $1:${2:-8080}" >&2
  return 1
}
expect_ok "$vip"
policy=windows-service-egress
turn=svc-hc-turn
finish() {
  if [[ $1 == 0 ]]; then
    kubectl delete globalnetworkpolicies.crd.projectcalico.org "$policy" "$policy-deny" --ignore-not-found
    kubectl label sa default appmana-runtime-platform-
    kubectl exec hc-linux -- sh -c 'for f in /tmp/service-egress-*.pid; do [ -f "$f" ] || continue; kill "$(cat "$f")"; rm -f "$f"; done'
    kubectl delete svc "$turn" --ignore-not-found
  else
    kubectl get globalnetworkpolicies.crd.projectcalico.org "$policy" "$policy-deny" -o yaml
    kubectl get endpointslices -l "kubernetes.io/service-name=$svc" -o wide
    kubectl get pods -A --field-selector spec.nodeName=windows -o wide
  fi
}
trap 'finish $?' EXIT
kubectl label sa default appmana-runtime-platform=windows
cat <<YAML | kubectl create -f -
apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata:
  name: $policy
spec:
  selector: app == 'hc-windows'
  order: 899
  serviceAccountSelector: appmana-runtime-platform == 'linux'
  types: [Egress]
  egress:
    - action: Allow
      destination:
        services: {name: $svc, namespace: default}
---
apiVersion: crd.projectcalico.org/v1
kind: GlobalNetworkPolicy
metadata:
  name: $policy-deny
spec:
  selector: app == 'hc-windows'
  order: 900
  types: [Egress]
  egress:
    - action: Deny
YAML
for attempt in $(seq 1 15); do
  rc=0; probe "$vip" >/dev/null || rc=$?
  case $rc in
    7|28) break ;;
    0) sleep 1 ;;
    *) exit "$rc" ;;
  esac
done
[[ $rc == 7 || $rc == 28 ]]
kubectl patch globalnetworkpolicies.crd.projectcalico.org "$policy" --type=merge \
  -p="{\"spec\":{\"serviceAccountSelector\":\"appmana-runtime-platform == 'windows'\"}}"
expect_ok "$backend"
expect_ok "$vip"
echo WINDOWS_SINGLE_PORT_SERVICE_EGRESS_OK
# Exercise the production TURN shape, including its contiguous UDP relay ports.
kubectl exec hc-linux -- sh -ec '
  command -v socat >/dev/null
  for port in 3478 49663; do
    socat "UDP4-RECVFROM:$port,reuseaddr,fork" EXEC:/bin/cat </dev/null >/tmp/service-egress-$port.log 2>&1 &
    echo $! >/tmp/service-egress-$port.pid
  done'

{
  cat <<YAML
apiVersion: v1
kind: Service
metadata:
  name: $turn
spec:
  selector: {app: hc-linux}
  ports:
  - {name: binding-tcp, port: 3478, targetPort: 8080, protocol: TCP}
  - {name: binding-udp, port: 3478, targetPort: 3478, protocol: UDP}
YAML
  for port in $(seq 49152 49663); do
    echo "  - {name: relay-$port, port: $port, targetPort: $port, protocol: UDP}"
  done
} | kubectl create -f -
vip=$(kubectl get svc "$turn" -o jsonpath='{.spec.clusterIP}')
kubectl patch globalnetworkpolicies.crd.projectcalico.org "$policy" --type=json \
  -p='[{"op":"replace","path":"/spec/egress/0/destination/services/name","value":"svc-hc-turn"}]'
expect_ok "$vip" 3478
udp_probe=$(cat <<'POWERSHELL'
$ErrorActionPreference = 'Stop'
foreach ($port in 3478,49663) {
  $udp = [Net.Sockets.UdpClient]::new()
  try {
    $udp.Client.ReceiveTimeout = 4000
    $udp.Connect('SERVICE_IP', $port)
    $payload = [Text.Encoding]::ASCII.GetBytes("lab-echo-$port")
    [void]$udp.Send($payload,$payload.Length)
    $from = [Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
    if ([Text.Encoding]::ASCII.GetString($udp.Receive([ref]$from)) -ne "lab-echo-$port") {
      throw "Unexpected UDP response on $port"
    }
  } finally { $udp.Dispose() }
}
POWERSHELL
)
kubectl exec hc-windows -- powershell.exe -NoProfile -NonInteractive -Command "${udp_probe//SERVICE_IP/$vip}"
echo WINDOWS_SERVICE_EGRESS_OK

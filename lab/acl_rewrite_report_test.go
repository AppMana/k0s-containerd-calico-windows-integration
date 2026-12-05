package main

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestEchoProbeSeparatesLateRepliesFromLostAndResetFlows(t *testing.T) {
	out := strings.Join([]string{
		"FAIL 2026-12-06T01:00:01.234Z TimedOut late=1830",
		"FAIL 2026-12-06T01:00:09.000Z TimedOut lost",
		"FAIL 2026-12-06T01:00:20.500Z ConnectionReset",
		"RESULT ok=397 fail=3",
	}, "\r\n")
	got, err := parseEchoProbe(out)
	if err != nil {
		t.Fatal(err)
	}
	want := echoProbe{OK: 397, Fail: 3, Late: 1, Lost: 1, Reset: 1, LateMax: 1830 * time.Millisecond}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// A socket error thrown by the read or write itself, TimedOut included
	// (TCP gave up retransmitting), is a broken connection: the probe closes it.
	thrown, err := parseEchoProbe("FAIL 2026-12-05T15:24:50.599Z TimedOut\nFAIL 2026-12-05T15:30:00.000Z EOF\nRESULT ok=10 fail=2\n")
	if err != nil {
		t.Fatal(err)
	}
	if want := (echoProbe{OK: 10, Fail: 2, Reset: 2}); thrown != want {
		t.Fatalf("got %+v, want %+v", thrown, want)
	}
	if _, err := parseEchoProbe("FAIL 2026-12-06T01:00:01.234Z TimedOut late=x\nRESULT ok=1 fail=1\n"); err == nil {
		t.Fatal("a malformed late= outcome must not be counted")
	}
	if _, err := parseEchoProbe("FAIL 2026-12-06T01:00:01.234Z TimedOut lost\n"); err == nil {
		t.Fatal("a probe without its RESULT line did not finish")
	}
	if _, err := parseEchoProbe("FAIL 2026-12-06T01:00:01.234Z TimedOut lost\nRESULT ok=1 fail=2\n"); err == nil {
		t.Fatal("RESULT must count every FAIL line")
	}
}

func TestRewriteReportKeepsTheOverlapWindowPerPlacement(t *testing.T) {
	out := strings.Join([]string{
		"endpoint=e network=Calico method=v2-add-remove acls=9 hcn_acls=9 varied=10.244.0.5/32/proto=6/remote_port=9002/rule=3",
		"REWRITE 01:00:00.000 9.1ms kind=addition add=4ms window=5ms placement=behind",
		"REWRITE 01:00:03.000 9.2ms kind=removal add=3ms window=6.5ms placement=ahead leaked=10.244.0.5/32/proto=6/remote_port=9002/rule=3",
		"REWRITE 01:00:06.000 9.3ms kind=addition add=3ms window=7ms placement=behind",
		"REWRITE 01:00:09.000 9.4ms kind=removal add=3ms window=4.5ms placement=ahead leaked=10.244.0.5/32/proto=6/remote_port=9002/rule=3",
		"REWRITE 01:00:12.000 9.5ms kind=removal add=3ms window=8ms placement=behind leaked=10.244.0.5/32/proto=6/remote_port=9002/rule=3",
	}, "\n")
	rewrites, err := parseRewrites(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(rewrites) != 5 || rewrites[1].Kind != "removal" || rewrites[1].Window != 6500*time.Microsecond {
		t.Fatalf("parsed %+v", rewrites)
	}
	got := leakWindows(rewrites)
	want := map[string]windowStats{
		"ahead":  {N: 2, Min: 4500 * time.Microsecond, Median: 5500 * time.Microsecond, Max: 6500 * time.Microsecond, Leaked: []string{"10.244.0.5/32/proto=6/remote_port=9002/rule=3"}},
		"behind": {N: 1, Min: 8 * time.Millisecond, Median: 8 * time.Millisecond, Max: 8 * time.Millisecond, Leaked: []string{"10.244.0.5/32/proto=6/remote_port=9002/rule=3"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if _, err := parseRewrites("REWRITE 01:00:00.000 9ms kind=removal err=boom\n"); err == nil {
		t.Fatal("a failed rewrite must fail the report")
	}
}

func TestOverlapAttemptsCountOnlyInsideOnePhase(t *testing.T) {
	phases := strings.Join([]string{
		"OVERLAP from=removal placement=ahead varied=x",
		"PHASE old 2026-12-06T01:00:00.000Z",
		"PHASE overlap 2026-12-06T01:00:10.000Z",
		"PHASE new 2026-12-06T01:00:20.000Z",
		"PHASE done 2026-12-06T01:00:30.000Z",
	}, "\n")
	attempts := strings.Join([]string{
		"OK 2026-12-06T00:59:59.900Z",
		"OK 2026-12-06T01:00:00.100Z",
		"OK 2026-12-06T01:00:09.900Z",
		"OK 2026-12-06T01:00:10.300Z",
		"NO 2026-12-06T01:00:15.000Z",
		"NO 2026-12-06T01:00:25.000Z",
		"NO 2026-12-06T01:00:29.950Z",
	}, "\n")
	got, err := classifyOverlap(phases, attempts, 200*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]reach{"old": {OK: 1}, "overlap": {OK: 1, No: 1}, "new": {No: 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestIPAMLeftoversSplitOrphansFromCooldown(t *testing.T) {
	blocks := []byte(`{"items":[{"spec":{"cidr":"10.244.1.0/30","allocations":[0,1,2,null],"attributes":[
		{"handle_id":"k8s-pod-network.a"},
		{"releasedAt":"2026-12-06T01:00:00Z"},
		{"secondary":{"note":"nobody"}}]}}]}`)
	got, err := classifyIPAMBlocks(blocks)
	if err != nil {
		t.Fatal(err)
	}
	released, _ := time.Parse(time.RFC3339, "2026-12-06T01:00:00Z")
	want := ipamLeftovers{
		Orphans:  []string{"10.244.1.2"},
		Cooldown: []cooldownEntry{{CIDR: "10.244.1.0/30", Ordinal: 1, Address: "10.244.1.1", ReleasedAt: released}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	reused := []byte(`{"items":[{"spec":{"cidr":"10.244.1.0/30","allocations":[0,1,null,null],"attributes":[
		{"handle_id":"k8s-pod-network.a"},{"handle_id":"k8s-pod-network.b"}]}}]}`)
	if left, err := unreclaimed(got.Cooldown, reused); err != nil || len(left) != 0 {
		t.Fatalf("an ordinal reassigned to a handle is reclaimed: %v %v", left, err)
	}
	if left, err := unreclaimed(got.Cooldown, blocks); err != nil || !reflect.DeepEqual(left, got.Cooldown) {
		t.Fatalf("an ordinal still held by its release is not reclaimed: %v %v", left, err)
	}
}

func TestGCBoundFollowsKubeControllersSyncPeriod(t *testing.T) {
	for leak, want := range map[string]time.Duration{"15m0s": 5*time.Second + 450*time.Second, "": 5*time.Second + 5*time.Minute, "0s": 5*time.Second + 5*time.Minute} {
		got, err := ipamGCBound(5, leak)
		if err != nil || got != want {
			t.Fatalf("leakGracePeriod %q: got %s %v, want %s", leak, got, err, want)
		}
	}
}

func TestFelixRuleAppliesAreCountedPerEndpointAndPhase(t *testing.T) {
	gate := strings.Join([]string{
		"PHASE quiet 2026-12-06T01:00:00.000Z",
		"== quiet 10.244.148.2",
		"PHASE churn 2026-12-06T01:03:00.000Z",
		"PHASE end 2026-12-06T01:06:00.000Z",
		"WINDOWS_ACL_CHURN_OK",
	}, "\n")
	felix := strings.Join([]string{
		`2026-12-06 00:59:59.999 [INFO][4321] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", WorkloadId:"default/hc-windows", EndpointId:"eth0"}`,
		`2026-12-06 01:01:00.000 [INFO][4321] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", WorkloadId:"default/hc-windows", EndpointId:"eth0"}`,
		`2026-12-06 01:03:10.500 [INFO][4321] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", WorkloadId:"default/hc-windows", EndpointId:"eth0"}`,
		`2026-12-06 01:04:00.000 [INFO][4321] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-b" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", WorkloadId:"default/other", EndpointId:"eth0"}`,
		`2026-12-06 01:05:00.000 [INFO][4321] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", WorkloadId:"default/hc-windows", EndpointId:"eth0"}`,
		`2026-12-06 01:05:30.000 [INFO][4321] felix/win_dataplane.go 300: Applying dataplane updates`,
		`2026-12-06 01:06:00.001 [INFO][4321] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", WorkloadId:"default/hc-windows", EndpointId:"eth0"}`,
	}, "\r\n")
	got, err := countFelixRuleApplies(gate, felix)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]map[string]int{
		"quiet": {"default/hc-windows": 1},
		"churn": {"default/hc-windows": 2, "default/other": 1},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if _, err := countFelixRuleApplies("WINDOWS_ACL_CHURN_OK\n", felix); err == nil {
		t.Fatal("a gate without its phase markers cannot be counted")
	}
}

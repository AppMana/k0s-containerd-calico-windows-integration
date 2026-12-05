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

func TestFelixWritesAreClassifiedAsChangesReordersAndRepeats(t *testing.T) {
	gate := "PHASE quiet 2026-12-06T01:00:00.000Z\nPHASE churn 2026-12-06T01:03:00.000Z\nPHASE end 2026-12-06T01:06:00.000Z\n"
	w := `WorkloadId:"default/hc-windows", EndpointId:"eth0"}`
	apply := func(at string) string {
		return at + ` [INFO][1] felix/endpoint_mgr.go 647: Applying endpoint rules endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", ` + w
	}
	rule := func(at, addrs string) string {
		return at + ` [DEBUG][1] felix/endpoint_mgr.go 652: Complete set of rules to be applied endpointId="ep-a" id=proto.WorkloadEndpointID{OrchestratorId:"k8s", ` + w +
			` rule=&{Type:ACL Id: Protocol:6 Action:Allow Direction:Out RemoteAddresses:` + addrs + ` RemotePorts:9000 Priority:1000}`
	}
	felix := strings.Join([]string{
		apply("2026-12-06 01:03:01.000"), rule("2026-12-06 01:03:01.000", "10.0.0.1"), // first write: a change
		apply("2026-12-06 01:03:05.000"), rule("2026-12-06 01:03:05.000", "10.0.0.1,10.0.0.2"), // change, 4 s later
		apply("2026-12-06 01:03:05.080"), rule("2026-12-06 01:03:05.080", "10.0.0.2,10.0.0.1"), // same set reordered, 80 ms later
		apply("2026-12-06 01:03:09.000"), rule("2026-12-06 01:03:09.000", "10.0.0.2,10.0.0.1"), // byte-identical repeat
	}, "\n")
	got, err := classifyFelixWrites(gate, felix)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]writeClasses{"default/hc-windows": {Writes: 4, Changes: 2, Reorders: 1, Repeats: 1,
		Gaps: []time.Duration{4 * time.Second, 80 * time.Millisecond, 3920 * time.Millisecond}}}
	if !reflect.DeepEqual(got["churn"], want) {
		t.Fatalf("got %+v, want %+v", got["churn"], want)
	}
	if _, err := classifyFelixWrites(gate, apply("2026-12-06 01:03:01.000")); err == nil {
		t.Fatal("a write without its debug rule lines cannot be classified")
	}
}

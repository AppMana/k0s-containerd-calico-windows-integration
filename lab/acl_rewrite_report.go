package main

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// echoProbe summarizes one persistent-connection echo probe. A round trip that
// misses its 3 s read deadline keeps waiting on the same connection: a late
// reply means the flow survived a drop window, lost means it never came back.
// Reset counts every other failure: the connection broke (reset, EOF) or a
// reconnect failed.
type echoProbe struct {
	OK, Fail, Late, Lost, Reset int
	LateMax                     time.Duration
}

func parseEchoProbe(out string) (echoProbe, error) {
	var p echoProbe
	finished := false
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) >= 3 && f[0] == "FAIL":
			p.Fail++
			// Three fields: a socket error thrown by the read, write or
			// connect (TimedOut there means TCP gave up retransmitting).
			// Four: the read missed its 3 s deadline and the probe waited on.
			switch {
			case len(f) == 3:
				p.Reset++
			case len(f) == 4 && f[2] == "TimedOut" && f[3] == "lost":
				p.Lost++
			case len(f) == 4 && f[2] == "TimedOut" && strings.HasPrefix(f[3], "late="):
				ms, err := strconv.Atoi(strings.TrimPrefix(f[3], "late="))
				if err != nil {
					return p, fmt.Errorf("probe line %q: %w", line, err)
				}
				p.Late++
				if d := time.Duration(ms) * time.Millisecond; d > p.LateMax {
					p.LateMax = d
				}
			default:
				return p, fmt.Errorf("probe line %q has no outcome", line)
			}
		case len(f) == 3 && f[0] == "RESULT":
			var ok, fail int
			if _, err := fmt.Sscanf(f[1]+" "+f[2], "ok=%d fail=%d", &ok, &fail); err != nil {
				return p, fmt.Errorf("probe result %q: %w", line, err)
			}
			if fail != p.Fail {
				return p, fmt.Errorf("probe reports %d failures but printed %d", fail, p.Fail)
			}
			p.OK, finished = ok, true
		}
	}
	if !finished {
		return p, fmt.Errorf("probe did not finish")
	}
	return p, nil
}

type rewrite struct {
	At, Kind, Placement, Leaked string
	Window                      time.Duration
}

func parseRewrites(out string) ([]rewrite, error) {
	var rs []rewrite
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r", ""), "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "REWRITE" {
			continue
		}
		r := rewrite{At: f[1]}
		for _, kv := range f[3:] {
			k, v, _ := strings.Cut(kv, "=")
			switch k {
			case "err":
				return nil, fmt.Errorf("rewrite failed: %s", line)
			case "kind":
				r.Kind = v
			case "placement":
				r.Placement = v
			case "leaked":
				r.Leaked = v
			case "window":
				d, err := time.ParseDuration(v)
				if err != nil {
					return nil, fmt.Errorf("rewrite line %q: %w", line, err)
				}
				r.Window = d
			}
		}
		rs = append(rs, r)
	}
	return rs, nil
}

// windowStats describes, for removals at one placement, how long the removed
// peer's allow stayed installed: from the Add's acceptance to the Remove's.
type windowStats struct {
	N                int
	Min, Median, Max time.Duration
	Leaked           []string
}

func leakWindows(rs []rewrite) map[string]windowStats {
	windows := map[string][]time.Duration{}
	leaked := map[string]map[string]bool{}
	for _, r := range rs {
		if r.Kind != "removal" || r.Placement == "" {
			continue
		}
		windows[r.Placement] = append(windows[r.Placement], r.Window)
		if leaked[r.Placement] == nil {
			leaked[r.Placement] = map[string]bool{}
		}
		if r.Leaked != "" {
			leaked[r.Placement][r.Leaked] = true
		}
	}
	out := map[string]windowStats{}
	for placement, ws := range windows {
		sort.Slice(ws, func(i, j int) bool { return ws[i] < ws[j] })
		median := ws[len(ws)/2]
		if len(ws)%2 == 0 {
			median = (ws[len(ws)/2-1] + ws[len(ws)/2]) / 2
		}
		var names []string
		for name := range leaked[placement] {
			names = append(names, name)
		}
		sort.Strings(names)
		out[placement] = windowStats{N: len(ws), Min: ws[0], Median: median, Max: ws[len(ws)-1], Leaked: names}
	}
	return out
}

// reach counts connection attempts to the varied peer that succeeded or not.
type reach struct{ OK, No int }

const overlapTimeLayout = "2006-01-02T15:04:05.000Z"

// classifyOverlap assigns each connection attempt to the overlap-hold phase it
// ran in. An attempt counts only if it started and its timeout ended inside one
// phase; attempts that straddle a phase change say nothing about either.
func classifyOverlap(harness, attempts string, timeout time.Duration) (map[string]reach, error) {
	type phase struct {
		name  string
		start time.Time
	}
	var phases []phase
	for _, line := range strings.Split(strings.ReplaceAll(harness, "\r", ""), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "PHASE" {
			at, err := time.Parse(overlapTimeLayout, f[2])
			if err != nil {
				return nil, fmt.Errorf("phase line %q: %w", line, err)
			}
			phases = append(phases, phase{f[1], at})
		}
	}
	if len(phases) != 4 || phases[3].name != "done" {
		return nil, fmt.Errorf("overlap-hold did not run its old, overlap and new phases: %v", phases)
	}
	out := map[string]reach{}
	for _, line := range strings.Split(strings.ReplaceAll(attempts, "\r", ""), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 || (f[0] != "OK" && f[0] != "NO") {
			continue
		}
		at, err := time.Parse(overlapTimeLayout, f[1])
		if err != nil {
			return nil, fmt.Errorf("attempt line %q: %w", line, err)
		}
		for i := 0; i < 3; i++ {
			if at.Before(phases[i].start) || at.Add(timeout).After(phases[i+1].start) {
				continue
			}
			r := out[phases[i].name]
			if f[0] == "OK" {
				r.OK++
			} else {
				r.No++
			}
			out[phases[i].name] = r
		}
	}
	return out, nil
}

type cooldownEntry struct {
	CIDR       string
	Affinity   string
	Ordinal    int
	Address    string
	ReleasedAt time.Time
}

// ipamLeftovers are the allocations no pod holds. An orphan's attribute has
// neither a handle nor releasedAt, so nothing can release it; a cooldown entry
// is a released address waiting out ipCooldownSeconds.
type ipamLeftovers struct {
	Orphans  []string
	Cooldown []cooldownEntry
}

type ipamBlockList struct {
	Items []struct {
		Spec struct {
			CIDR        string `json:"cidr"`
			Affinity    string `json:"affinity"`
			Allocations []*int `json:"allocations"`
			Attributes  []struct {
				Handle     *string    `json:"handle_id"`
				ReleasedAt *time.Time `json:"releasedAt"`
			} `json:"attributes"`
		} `json:"spec"`
	} `json:"items"`
}

func ordinalAddress(cidr string, ordinal int) (string, error) {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return "", err
	}
	b := p.Masked().Addr().As16()
	carry := ordinal
	for i := 15; i >= 0 && carry > 0; i-- {
		sum := int(b[i]) + carry
		b[i], carry = byte(sum), sum>>8
	}
	a := netip.AddrFrom16(b)
	if p.Addr().Is4() {
		a = a.Unmap()
	}
	return a.String(), nil
}

func classifyIPAMBlocks(data []byte) (ipamLeftovers, error) {
	var blocks ipamBlockList
	var out ipamLeftovers
	if err := json.Unmarshal(data, &blocks); err != nil {
		return out, err
	}
	for _, b := range blocks.Items {
		for o, a := range b.Spec.Allocations {
			if a == nil {
				continue
			}
			attr := b.Spec.Attributes[*a]
			if attr.Handle != nil && *attr.Handle != "" {
				continue
			}
			address, err := ordinalAddress(b.Spec.CIDR, o)
			if err != nil {
				return out, err
			}
			if attr.ReleasedAt == nil {
				out.Orphans = append(out.Orphans, address)
				continue
			}
			out.Cooldown = append(out.Cooldown, cooldownEntry{CIDR: b.Spec.CIDR, Affinity: b.Spec.Affinity, Ordinal: o, Address: address, ReleasedAt: *attr.ReleasedAt})
		}
	}
	return out, nil
}

// unreclaimed returns the cooldown entries whose ordinal is still held by the
// same release; a freed or reassigned ordinal, or a released block, is reclaimed.
func unreclaimed(before []cooldownEntry, after []byte) ([]cooldownEntry, error) {
	var blocks ipamBlockList
	if err := json.Unmarshal(after, &blocks); err != nil {
		return nil, err
	}
	var left []cooldownEntry
	for _, e := range before {
		for _, b := range blocks.Items {
			if b.Spec.CIDR != e.CIDR || e.Ordinal >= len(b.Spec.Allocations) || b.Spec.Allocations[e.Ordinal] == nil {
				continue
			}
			attr := b.Spec.Attributes[*b.Spec.Allocations[e.Ordinal]]
			if (attr.Handle == nil || *attr.Handle == "") && attr.ReleasedAt != nil && attr.ReleasedAt.Equal(e.ReleasedAt) {
				left = append(left, e)
			}
		}
	}
	return left, nil
}

// ipamGCBound is how long a released address may stay in cooldown: its
// ipCooldownSeconds plus kube-controllers' periodic IPAM sync, which runs
// garbageCollectColdIPs every leakGracePeriod/2, or every 5 minutes when
// leakGracePeriod is unset or zero.
func ipamGCBound(cooldownSeconds int, leakGracePeriod string) (time.Duration, error) {
	period := 5 * time.Minute
	if leakGracePeriod != "" {
		grace, err := time.ParseDuration(leakGracePeriod)
		if err != nil {
			return 0, err
		}
		if grace > 0 {
			period = grace / 2
		}
	}
	return time.Duration(cooldownSeconds)*time.Second + period, nil
}

// writeClasses sorts one workload's Felix ACL writes by what changed since
// that workload's previous write: a Change alters the rule set, a Reorder
// repeats it with the addresses of some rule in another order (HNS sees an
// identical policy), and a Repeat is byte-identical. Gaps are the times since
// the workload's previous write.
type writeClasses struct {
	Writes, Changes, Reorders, Repeats int
	Gaps                               []time.Duration
}

var ruleAddresses = regexp.MustCompile(`((?:Remote|Local)Addresses:)([^ }"]*)`)

func canonicalRule(rule string) string {
	return ruleAddresses.ReplaceAllStringFunc(rule, func(m string) string {
		sub := ruleAddresses.FindStringSubmatch(m)
		addrs := strings.Split(sub[2], ",")
		sort.Strings(addrs)
		return sub[1] + strings.Join(addrs, ",")
	})
}

// classifyFelixWrites needs Felix at debug level: each "Applying endpoint
// rules" line is followed by one "Complete set of rules to be applied" line
func parseChurnGatePhases(gate string) ([]time.Time, []string, error) {
	var phases []time.Time
	var names []string
	for _, line := range strings.Split(strings.ReplaceAll(gate, "\r", ""), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 && f[0] == "PHASE" {
			at, err := time.Parse(overlapTimeLayout, f[2])
			if err != nil {
				return nil, nil, fmt.Errorf("phase line %q: %w", line, err)
			}
			phases, names = append(phases, at), append(names, f[1])
		}
	}
	if len(names) != 3 || names[0] != "quiet" || names[1] != "churn" || names[2] != "end" {
		return nil, nil, fmt.Errorf("churn gate did not mark its quiet, churn and end phases: %v", names)
	}
	return phases, names, nil
}

// per rule of that write.
func classifyFelixWrites(gate, felix string) (map[string]map[string]writeClasses, error) {
	type write struct {
		at                 time.Time
		workload, endpoint string
		rules              []string
	}
	phases, names, err := parseChurnGatePhases(gate)
	if err != nil {
		return nil, err
	}
	field := func(line, key string) string {
		_, rest, ok := strings.Cut(line, key)
		if !ok {
			return ""
		}
		v, _, _ := strings.Cut(rest, `"`)
		return v
	}
	var writes []*write
	open := map[string]*write{}
	ruleLines := 0
	for _, line := range strings.Split(strings.ReplaceAll(felix, "\r", ""), "\n") {
		applying := strings.Contains(line, " Applying endpoint rules ")
		ruleLine := strings.Contains(line, " Complete set of rules to be applied ")
		if !applying && !ruleLine {
			continue
		}
		endpoint := field(line, `endpointId="`)
		if applying {
			at, err := time.Parse("2006-01-02 15:04:05.000", line[:min(23, len(line))])
			if err != nil {
				return nil, fmt.Errorf("felix line %q: %w", line, err)
			}
			w := &write{at: at, workload: field(line, `WorkloadId:"`), endpoint: endpoint}
			writes = append(writes, w)
			open[endpoint] = w
			continue
		}
		ruleLines++
		w := open[endpoint]
		if w == nil {
			return nil, fmt.Errorf("rule line before its write: %q", line)
		}
		_, rule, _ := strings.Cut(line, " rule=")
		w.rules = append(w.rules, rule)
	}
	if len(writes) > 0 && ruleLines == 0 {
		return nil, fmt.Errorf("felix logged %d writes but no rule lines; it must run at debug level", len(writes))
	}
	out := map[string]map[string]writeClasses{}
	last := map[string]*write{}
	for _, w := range writes {
		prev := last[w.workload]
		last[w.workload] = w
		phase := ""
		for i := 0; i < 2; i++ {
			if !w.at.Before(phases[i]) && w.at.Before(phases[i+1]) {
				phase = names[i]
			}
		}
		if phase == "" {
			continue
		}
		if out[phase] == nil {
			out[phase] = map[string]writeClasses{}
		}
		c := out[phase][w.workload]
		c.Writes++
		switch {
		case prev == nil:
			c.Changes++
		case strings.Join(prev.rules, "\n") == strings.Join(w.rules, "\n"):
			c.Repeats++
		default:
			same := len(prev.rules) == len(w.rules)
			for i := 0; same && i < len(w.rules); i++ {
				same = canonicalRule(prev.rules[i]) == canonicalRule(w.rules[i])
			}
			if same {
				c.Reorders++
			} else {
				c.Changes++
			}
		}
		if prev != nil {
			c.Gaps = append(c.Gaps, w.at.Sub(prev.at))
		}
		out[phase][w.workload] = c
	}
	return out, nil
}

// setPolicyHoldFor is the hold method that checks a setpolicy-members
// method's sets are enforced, or "" for other methods.
func setPolicyHoldFor(method string) string {
	if api, ok := strings.CutPrefix(method, "setpolicy-members/"); ok {
		return "setpolicy-hold/" + api
	}
	if api, ok := strings.CutPrefix(method, "setpolicy-members-v4/"); ok {
		return "setpolicy-hold-v4/" + api
	}
	return ""
}

// setPolicyArgs are the hns-acl-rewrite set flags. The default size, 17, is
// the longest remote address list measured on a production Windows endpoint ACL.
func setPolicyArgs() ([]string, error) {
	families := os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_SET_FAMILIES")
	if families == "" {
		families = "4,6"
	}
	size := os.Getenv("LABCONTAINERS_WINDOWS_ACL_REWRITE_SET_SIZE")
	if size == "" {
		size = "17"
	}
	if n, err := strconv.Atoi(size); err != nil || n < 1 {
		return nil, fmt.Errorf("LABCONTAINERS_WINDOWS_ACL_REWRITE_SET_SIZE must be a positive integer")
	}
	return []string{"-set-families", families, "-set-size", size}, nil
}

// setPolicyHoldControl requires the varied peer to be denied before it joins
// the set, allowed while a member and denied again once it leaves.
func setPolicyHoldControl(r map[string]reach) error {
	if r["old"].OK != 0 || r["old"].No == 0 || r["overlap"].OK == 0 || r["overlap"].No != 0 || r["new"].OK != 0 || r["new"].No == 0 {
		return fmt.Errorf("set membership was not enforced (%+v)", r)
	}
	return nil
}

// countFelixSetPolicyUpdates counts HCN SetPolicy batch updates logged by
// Windows Felix ("Updating HCN SetPolicies") inside the quiet and churn phases.
func countFelixSetPolicyUpdates(gate, felix string) (map[string]int, error) {
	phases, names, err := parseChurnGatePhases(gate)
	if err != nil {
		return nil, err
	}
	out := map[string]int{"quiet": 0, "churn": 0}
	for _, line := range strings.Split(strings.ReplaceAll(felix, "\r", ""), "\n") {
		if !strings.Contains(line, " Updating HCN SetPolicies ") {
			continue
		}
		at, err := time.Parse("2006-01-02 15:04:05.000", line[:min(23, len(line))])
		if err != nil {
			return nil, fmt.Errorf("felix SetPolicy line %q: %w", line, err)
		}
		for i := 0; i < 2; i++ {
			if !at.Before(phases[i]) && at.Before(phases[i+1]) {
				out[names[i]]++
			}
		}
	}
	return out, nil
}

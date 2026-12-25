//go:build windows

// hns-acl-rewrite re-applies a workload endpoint's ACLs through one HNS
// mechanism at a fixed interval, so a probe holding connections through that
// endpoint shows whether the mechanism disturbs established flows.
//
// Every rewrite changes one rule's remote addresses, alternating between the
// endpoint's set with the varied address (B) and without it (A), starting with
// B: half the rewrites add a peer and half remove it. With -vary-port the
// varied rule is the endpoint's outbound IPv4 allow for that remote port and
// -vary-address is the peer; without it an unused TEST-NET address goes on the
// first IPv4 rule that names remote addresses.
//
// Methods:
//
//	v1-same            HNS v1 endpoint POST with the endpoint's current ACLs (what Felix sends when nothing changed)
//	v1-changed         HNS v1 endpoint POST with the alternating set (what Felix sends on an IP set change)
//	v2-update          HCN ModifyEndpointSettings Policy/Update with the alternating set
//	v2-add-remove      HCN Policy/Add of the whole new set in the other priority band, then Policy/Remove of the old set
//	v2-additions-only  an addition is one HCN Policy/Add of a rule for the added peer only; a removal is
//	                   v2-add-remove's Add of the whole new set, then Remove of the old set and its added rules
//	setpolicy-members/API  the varied rule names HNS IP sets (network SetPolicies) instead of addresses;
//	                   only the sets' members alternate. API (v1 or v2) writes the set-referencing ACLs
//	                   once; -set-families picks the IPv4 set, the IPv6 set or both, -set-size their size
//	setpolicy-hold/API installs the sets without the peer, adds it, then removes it again, holding each
//	                   phase for -hold, so a probe can see whether set membership is enforced
//	overlap-hold       installs the -from transition's old set, Adds the new set -placement ahead of or behind
//	                   it and holds both for -hold before the Remove, so a probe can see what the overlap allows
//
// The two priority bands are the endpoint's own priorities (band 0) and the
// same priorities plus 20000 (band 1); HNS evaluates lower priorities first,
// so a new set in band 0 is ahead of an old set in band 1. After every v2
// Add/Remove rewrite the endpoint's ACL count must equal the expected set.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/hcn"
)

const (
	extraAddress = "192.0.2.1/32"
	bandOffset   = 20000
	// extraV6Member alternates in the IPv6 set alongside the varied IPv4 peer.
	extraV6Member = "2001:db8:ac1::ffff"
)

func main() {
	ip := flag.String("ip", "", "workload IPv4 address of the endpoint")
	method := flag.String("method", "", "v1-same, v1-changed, v2-update, v2-add-remove, v2-additions-only, setpolicy-diagnose, setpolicy-ingress/{LocalAddresses,RemoteAddresses}, setpolicy-members[-v4]/{v1,v2}, setpolicy-hold[-v4]/{v1,v2} or overlap-hold")
	count := flag.Int("count", 60, "rewrites to perform")
	interval := flag.Duration("interval", 3*time.Second, "time between rewrites")
	varyPort := flag.String("vary-port", "", "remote port of the outbound allow rule whose peer alternates")
	varyAddress := flag.String("vary-address", "", "peer CIDR added to and removed from that rule")
	ingressPort := flag.String("ingress-port", "9003", "local TCP port used by setpolicy-ingress")
	from := flag.String("from", "removal", "overlap-hold: removal (old set allows the peer) or addition (new set allows it)")
	placement := flag.String("placement", "ahead", "overlap-hold: the new set's band relative to the old set, ahead or behind")
	hold := flag.Duration("hold", 15*time.Second, "overlap-hold and setpolicy-hold: time spent in each phase")
	setFamilies := flag.String("set-families", "4,6", "setpolicy methods: IP families that get a set, 4, 6 or 4,6")
	setSize := flag.Int("set-size", 17, "setpolicy methods: members of each set without the alternating one")
	flag.Parse()

	endpoint, err := findEndpoint(*ip)
	if err != nil {
		log.Fatal(err)
	}
	acls, err := currentACLs(endpoint)
	if err != nil {
		log.Fatal(err)
	}
	if len(acls) == 0 {
		log.Fatal("endpoint has no ACL policies to re-apply")
	}
	network, err := hcn.GetNetworkByName(endpoint.VirtualNetworkName)
	if err != nil {
		log.Fatal(err)
	}
	v := newVariation(acls, *varyPort, *varyAddress)
	a, b := settings(acls), settings(v.with(acls))
	for _, s := range a {
		if int(s.Priority)+bandOffset > 0xffff {
			log.Fatalf("priority %d does not fit a second band", s.Priority)
		}
	}
	n, err := aclCount(endpoint.Id)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("endpoint=%s network=%s method=%s acls=%d hcn_acls=%d varied=%s\n", endpoint.Id, network.Name, *method, len(acls), n, v)
	// Leave the endpoint with the ACLs it started with, also on failure.
	var restore func()
	restore = func() {
		if err := v2Apply(endpoint.Id, hcn.RequestTypeUpdate, a); err != nil {
			log.Printf("restore through HCN: %v", err)
		}
		if err := v1Apply(endpoint.Id, acls); err != nil {
			log.Fatalf("restore: %v", err)
		}
	}
	fatal = func(v ...any) {
		log.Print(v...)
		restore()
		os.Exit(1)
	}
	defer func() { restore() }()

	if *method == "overlap-hold" {
		overlapHold(endpoint.Id, v, a, b, *from, *placement, *hold)
		return
	}
	if *method == "setpolicy-diagnose" {
		diagnoseSetPolicy(network, endpoint.Id, acls, v)
		return
	}
	var sets *setProbe
	if kind, api, ok := parseSetMethod(*method); ok {
		if kind == "setpolicy-ingress" {
			if err := runIngressSetHold(network, endpoint.Id, acls, v.address, api, *ingressPort, *hold, &restore); err != nil {
				fatal(err)
			}
			return
		}
		f, err := parseFamilies(*setFamilies)
		if err != nil {
			fatal(err)
		}
		if strings.HasSuffix(kind, "-v4") {
			f = families{v4: true, v6: false}
		}
		sets, err = installSets(network, endpoint.Id, acls, v, f, *setSize, api)
		if err != nil {
			fatal(err)
		}
		// The deferred restore puts back the endpoint's own ACLs, so they
		// stop naming the sets, before the sets go.
		prev := restore
		restore = func() {
			prev()
			sets.remove()
		}
		if kind == "setpolicy-hold" || kind == "setpolicy-hold-v4" {
			setHold(sets, *hold)
			return
		}
	}
	bands := &bandState{endpoint: endpoint.Id}
	if *method == "v2-add-remove" || *method == "v2-additions-only" {
		if err := bands.start(a); err != nil {
			fatal("install band 0: ", err)
		}
	}
	for i := 0; i < *count; i++ {
		addition := i%2 == 0
		kind := "removal"
		target := a
		if addition {
			kind, target = "addition", b
		}
		start := time.Now().UTC()
		var detail string
		switch *method {
		case "v1-same":
			err = v1Apply(endpoint.Id, acls)
		case "v1-changed":
			if addition {
				err = v1Apply(endpoint.Id, v.with(acls))
			} else {
				err = v1Apply(endpoint.Id, acls)
			}
		case "v2-update":
			err = v2Apply(endpoint.Id, hcn.RequestTypeUpdate, target)
		case "v2-add-remove":
			detail, err = bands.swap(target, v.leaked(addition))
		case "v2-additions-only":
			if addition {
				detail, err = bands.addRule(v.delta(bands.current))
			} else {
				detail, err = bands.swap(target, v.leaked(addition))
			}
		default:
			if sets == nil {
				fatal("unknown method ", *method)
			}
			err = sets.apply(hcn.RequestTypeUpdate, addition)
		}
		took := time.Since(start)
		if err != nil {
			fmt.Printf("REWRITE %s %s kind=%s err=%v\n", start.Format("15:04:05.000"), took, kind, err)
		} else {
			fmt.Printf("REWRITE %s %s kind=%s%s\n", start.Format("15:04:05.000"), took, kind, detail)
		}
		if bands.installed != nil {
			if err := bands.verify(); err != nil {
				fatal(err)
			}
		}
		time.Sleep(*interval)
	}
}

// variation is the one rule that alternates between sets A and B.
type variation struct {
	index   int
	address string
	acl     hcsshim.ACLPolicy
}

func newVariation(acls []hcsshim.ACLPolicy, port, address string) variation {
	if port == "" {
		for i := range acls {
			if acls[i].RemoteAddresses != "" && !strings.Contains(acls[i].RemoteAddresses, ":") {
				return variation{index: i, address: extraAddress, acl: acls[i]}
			}
		}
		log.Fatal("no IPv4 rule with remote addresses to vary")
	}
	if address == "" {
		log.Fatal("-vary-port needs -vary-address")
	}
	found := -1
	for i := range acls {
		if acls[i].Action == hcsshim.Allow && acls[i].Direction == hcsshim.Out && remotePorts(acls[i]) == port &&
			acls[i].RemoteAddresses != "" && !strings.Contains(acls[i].RemoteAddresses, ":") {
			if found >= 0 {
				log.Fatalf("more than one outbound IPv4 allow rule for remote port %s", port)
			}
			found = i
		}
	}
	if found < 0 {
		log.Fatalf("no outbound IPv4 allow rule for remote port %s", port)
	}
	for _, a := range strings.Split(acls[found].RemoteAddresses, ",") {
		if a == address {
			log.Fatalf("the rule for remote port %s already allows %s", port, address)
		}
	}
	return variation{index: found, address: address, acl: acls[found]}
}

func (v variation) String() string {
	return fmt.Sprintf("%s/proto=%s/remote_port=%s/rule=%d", v.address, protocols(v.acl), remotePorts(v.acl), v.index)
}

func (v variation) with(acls []hcsshim.ACLPolicy) []hcsshim.ACLPolicy {
	out := append([]hcsshim.ACLPolicy(nil), acls...)
	out[v.index].RemoteAddresses += "," + v.address
	return out
}

// delta is the varied rule allowing only the added peer, in the band of current.
func (v variation) delta(current []hcn.AclPolicySetting) hcn.AclPolicySetting {
	s := setting(v.acl)
	s.RemoteAddresses = v.address
	s.Priority = current[v.index].Priority
	return s
}

// leaked names the peer whose allow stays installed until a removal's Remove.
func (v variation) leaked(addition bool) string {
	if addition {
		return ""
	}
	return v.String()
}

// bandState tracks what a v2 Add/Remove method has installed on the endpoint.
type bandState struct {
	endpoint  string
	band      int
	current   []hcn.AclPolicySetting // the whole set in the current band
	installed []hcn.AclPolicySetting // current plus rules added on top of it
}

func (s *bandState) start(set []hcn.AclPolicySetting) error {
	s.band, s.current = 0, inBand(set, 0)
	s.installed = s.current
	if err := v2Apply(s.endpoint, hcn.RequestTypeUpdate, s.current); err != nil {
		return err
	}
	return s.verify()
}

func (s *bandState) swap(set []hcn.AclPolicySetting, leaked string) (string, error) {
	next := 1 - s.band
	placement := "behind"
	if next == 0 {
		placement = "ahead"
	}
	newSet := inBand(set, next)
	t0 := time.Now()
	if err := v2Apply(s.endpoint, hcn.RequestTypeAdd, newSet); err != nil {
		return "", fmt.Errorf("add: %w", err)
	}
	added := time.Now()
	if err := v2Apply(s.endpoint, hcn.RequestTypeRemove, s.installed); err != nil {
		return "", fmt.Errorf("remove: %w", err)
	}
	removed := time.Now()
	s.band, s.current, s.installed = next, newSet, newSet
	// The window runs from the Add's acceptance to the Remove's: the time both sets are installed.
	detail := fmt.Sprintf(" add=%s window=%s placement=%s", added.Sub(t0), removed.Sub(added), placement)
	if leaked != "" {
		detail += " leaked=" + leaked
	}
	return detail, nil
}

func (s *bandState) addRule(rule hcn.AclPolicySetting) (string, error) {
	t0 := time.Now()
	if err := v2Apply(s.endpoint, hcn.RequestTypeAdd, []hcn.AclPolicySetting{rule}); err != nil {
		return "", fmt.Errorf("add: %w", err)
	}
	s.installed = append(append([]hcn.AclPolicySetting(nil), s.installed...), rule)
	return fmt.Sprintf(" add=%s", time.Since(t0)), nil
}

func (s *bandState) verify() error {
	n, err := aclCount(s.endpoint)
	if err != nil {
		return err
	}
	if n != len(s.installed) {
		return fmt.Errorf("COUNT endpoint holds %d ACLs, want %d", n, len(s.installed))
	}
	return nil
}

// overlapHold prints a PHASE line with the UTC time at the start of each phase:
// old (only the old set), overlap (both sets), new (only the new set), done.
func overlapHold(endpoint string, v variation, a, b []hcn.AclPolicySetting, from, placement string, hold time.Duration) {
	oldSet, newSet := b, a
	switch from {
	case "removal":
	case "addition":
		oldSet, newSet = a, b
	default:
		fatal("unknown -from ", from)
	}
	oldBand, newBand := 1, 0
	switch placement {
	case "ahead":
	case "behind":
		oldBand, newBand = 0, 1
	default:
		fatal("unknown -placement ", placement)
	}
	oldSet, newSet = inBand(oldSet, oldBand), inBand(newSet, newBand)
	s := &bandState{endpoint: endpoint}
	phase := func(name string) {
		fmt.Printf("PHASE %s %s\n", name, time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	must := func(err error) {
		if err != nil {
			fatal(err)
		}
	}
	fmt.Printf("OVERLAP from=%s placement=%s varied=%s\n", from, placement, v)
	must(v2Apply(endpoint, hcn.RequestTypeUpdate, oldSet))
	s.installed = oldSet
	must(s.verify())
	phase("old")
	time.Sleep(hold)
	must(v2Apply(endpoint, hcn.RequestTypeAdd, newSet))
	phase("overlap")
	s.installed = append(append([]hcn.AclPolicySetting(nil), oldSet...), newSet...)
	must(s.verify())
	time.Sleep(hold)
	must(v2Apply(endpoint, hcn.RequestTypeRemove, oldSet))
	phase("new")
	s.installed = newSet
	must(s.verify())
	time.Sleep(hold)
	phase("done")
}

func inBand(set []hcn.AclPolicySetting, band int) []hcn.AclPolicySetting {
	out := append([]hcn.AclPolicySetting(nil), set...)
	for i := range out {
		out[i].Priority += uint16(band * bandOffset)
	}
	return out
}

func findEndpoint(ip string) (*hcsshim.HNSEndpoint, error) {
	endpoints, err := hcsshim.HNSListEndpointRequest()
	if err != nil {
		return nil, err
	}
	for i := range endpoints {
		if endpoints[i].IPAddress.String() == ip && !endpoints[i].IsRemoteEndpoint {
			return &endpoints[i], nil
		}
	}
	return nil, fmt.Errorf("no local endpoint with address %s", ip)
}

func currentACLs(endpoint *hcsshim.HNSEndpoint) ([]hcsshim.ACLPolicy, error) {
	var acls []hcsshim.ACLPolicy
	for _, raw := range endpoint.Policies {
		var policy hcsshim.ACLPolicy
		if err := json.Unmarshal(raw, &policy); err != nil {
			return nil, err
		}
		if policy.Type == hcsshim.ACL {
			acls = append(acls, policy)
		}
	}
	return acls, nil
}

func aclCount(id string) (int, error) {
	endpoint, err := hcn.GetEndpointByID(id)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, p := range endpoint.Policies {
		if p.Type == hcn.ACL {
			n++
		}
	}
	return n, nil
}

func v1Apply(id string, acls []hcsshim.ACLPolicy) error {
	endpoint := &hcsshim.HNSEndpoint{Id: id}
	policies := make([]*hcsshim.ACLPolicy, len(acls))
	for i := range acls {
		policies[i] = &acls[i]
	}
	return endpoint.ApplyACLPolicy(policies...)
}

func protocols(acl hcsshim.ACLPolicy) string {
	if acl.Protocols == "" && acl.Protocol != 0 {
		return strconv.Itoa(int(acl.Protocol))
	}
	return acl.Protocols
}

func remotePorts(acl hcsshim.ACLPolicy) string {
	if acl.RemotePorts == "" && acl.RemotePort != 0 {
		return strconv.Itoa(int(acl.RemotePort))
	}
	return acl.RemotePorts
}

func localPorts(acl hcsshim.ACLPolicy) string {
	if acl.LocalPorts == "" && acl.LocalPort != 0 {
		return strconv.Itoa(int(acl.LocalPort))
	}
	return acl.LocalPorts
}

func setting(acl hcsshim.ACLPolicy) hcn.AclPolicySetting {
	return hcn.AclPolicySetting{
		Protocols: protocols(acl), Action: hcn.ActionType(acl.Action), Direction: hcn.DirectionType(acl.Direction),
		LocalAddresses: acl.LocalAddresses, RemoteAddresses: acl.RemoteAddresses,
		LocalPorts: localPorts(acl), RemotePorts: remotePorts(acl),
		RuleType: hcn.RuleType(acl.RuleType), Priority: acl.Priority,
	}
}

func settings(acls []hcsshim.ACLPolicy) []hcn.AclPolicySetting {
	out := make([]hcn.AclPolicySetting, len(acls))
	for i := range acls {
		out[i] = setting(acls[i])
	}
	return out
}

func v2Apply(id string, request hcn.RequestType, acls []hcn.AclPolicySetting) error {
	var policies []hcn.EndpointPolicy
	for _, acl := range acls {
		raw, err := json.Marshal(acl)
		if err != nil {
			return err
		}
		policies = append(policies, hcn.EndpointPolicy{Type: hcn.ACL, Settings: raw})
	}
	body, err := json.Marshal(hcn.PolicyEndpointRequest{Policies: policies})
	if err != nil {
		return err
	}
	return hcn.ModifyEndpointSettings(id, &hcn.ModifyEndpointSettingRequest{
		ResourceType: hcn.EndpointResourceTypePolicy, RequestType: request, Settings: body,
	})
}

// fatal restores the endpoint's ACLs before exiting once main has read them.
var fatal = func(v ...any) { log.Fatal(v...) }

func init() {
	log.SetOutput(os.Stderr)
}

//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Microsoft/hcsshim"
	"github.com/Microsoft/hcsshim/hcn"
)

// setProbe is the IP sets a setpolicy method installed and the ACLs that name them.
type setProbe struct {
	network  *hcn.HostComputeNetwork
	endpoint string
	v4, v6   []string // members without the alternating one
	peer     string   // the alternating IPv4 member: the varied peer
	removed  bool
}

func (p *setProbe) specs(addition bool) []setSpec {
	var out []setSpec
	if p.v4 != nil {
		out = append(out, setSpec{ID: setIDv4, Members: withMember(p.v4, p.peer, addition)})
	}
	if p.v6 != nil {
		out = append(out, setSpec{ID: setIDv6, Members: withMember(p.v6, extraV6Member, addition)})
	}
	return out
}

// apply sends every set in one network request, so one rewrite is one HNS call.
func (p *setProbe) apply(request hcn.RequestType, addition bool) error {
	body, err := setPolicyRequest(p.specs(addition))
	if err != nil {
		return err
	}
	if err := p.network.ModifyNetworkSettings(&hcn.ModifyNetworkSettingRequest{
		ResourceType: hcn.NetworkResourceTypePolicy, RequestType: request, Settings: body,
	}); err != nil {
		return fmt.Errorf("SetPolicy %s %s: %w", request, body, err)
	}
	return nil
}

func (p *setProbe) remove() {
	if p.removed {
		return
	}
	p.removed = true
	if err := p.apply(hcn.RequestTypeRemove, false); err != nil {
		fmt.Printf("SETS remove: %v\n", err)
	}
}

// installSets creates the sets without the peer and points the varied rule at
// them through the given API.
func installSets(network *hcn.HostComputeNetwork, endpoint string, acls []hcsshim.ACLPolicy, v variation, f families, size int, api string) (*setProbe, error) {
	globals, err := hcn.GetGlobals()
	if err != nil {
		return nil, err
	}
	supported := hcn.GetSupportedFeatures()
	fmt.Printf("SETS hns_version=%d.%d set_policy=%v families_v4=%v families_v6=%v size=%d acl_api=%s\n",
		globals.Version.Major, globals.Version.Minor, supported.SetPolicy, f.v4, f.v6, size, api)
	if err := hcn.SetPolicySupported(); err != nil {
		return nil, err
	}
	addresses := strings.Split(acls[v.index].RemoteAddresses, ",")
	p := &setProbe{network: network, endpoint: endpoint, removed: true}
	if f.v4 {
		peer, _, err := member(v.address)
		if err != nil {
			return nil, err
		}
		p.peer = peer
		if p.v4, err = paddedMembers(addresses, false, size); err != nil {
			return nil, err
		}
	}
	if f.v6 {
		if p.v6, err = paddedMembers(nil, true, size); err != nil {
			return nil, err
		}
	}
	if err := p.apply(hcn.RequestTypeAdd, false); err != nil {
		return nil, err
	}
	p.removed = false
	var v4ID, v6ID string
	if f.v4 {
		v4ID = setIDv4
	}
	if f.v6 {
		v6ID = setIDv6
	}
	referencing := referencingACLs(acls, v.index, v4ID, v6ID)
	switch api {
	case "v1":
		err = v1Apply(endpoint, referencing)
	case "v2":
		err = v2Apply(endpoint, hcn.RequestTypeUpdate, settings(referencing))
	}
	if err != nil {
		p.remove()
		return nil, fmt.Errorf("ACLs naming the sets through %s: %w", api, err)
	}
	n, err := aclCount(endpoint)
	if err != nil {
		p.remove()
		return nil, err
	}
	if n != len(referencing) {
		p.remove()
		return nil, fmt.Errorf("COUNT endpoint holds %d ACLs, want %d", n, len(referencing))
	}
	return p, nil
}

// setHold prints PHASE lines like overlap-hold: old (sets without the peer),
// overlap (with it), new (without it again), done.
func setHold(p *setProbe, hold time.Duration) {
	phase := func(name string) {
		fmt.Printf("PHASE %s %s\n", name, time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	phase("old")
	time.Sleep(hold)
	if err := p.apply(hcn.RequestTypeUpdate, true); err != nil {
		fatal(err)
	}
	phase("overlap")
	time.Sleep(hold)
	if err := p.apply(hcn.RequestTypeUpdate, false); err != nil {
		fatal(err)
	}
	phase("new")
	time.Sleep(hold)
	phase("done")
}

func rawSetModify(network *hcn.HostComputeNetwork, reqType hcn.RequestType, rawSettings ...string) error {
	var req struct {
		Policies []networkPolicy
	}
	for _, s := range rawSettings {
		req.Policies = append(req.Policies, networkPolicy{Type: "SetPolicy", Settings: json.RawMessage(s)})
	}
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	return network.ModifyNetworkSettings(&hcn.ModifyNetworkSettingRequest{
		ResourceType: hcn.NetworkResourceTypePolicy,
		RequestType:  reqType,
		Settings:     body,
	})
}

func diagnoseSetPolicy(network *hcn.HostComputeNetwork, endpoint string, acls []hcsshim.ACLPolicy, v variation) {
	globals, err := hcn.GetGlobals()
	if err != nil {
		fmt.Printf("SETPOLICY_DIAG globals_err=%v\n", err)
		return
	}
	supported := hcn.GetSupportedFeatures()
	var netPolTypes []string
	for _, np := range network.Policies {
		netPolTypes = append(netPolTypes, string(np.Type))
	}
	fmt.Printf("SETPOLICY_DIAG hns_version=%d.%d set_policy=%v acl_rule_id=%v net_type=%s net_flags=%d existing_net_policies=%s\n",
		globals.Version.Major, globals.Version.Minor, supported.SetPolicy, supported.Acl.AclRuleId,
		network.Type, network.Flags, strings.Join(netPolTypes, ","))

	tryRaw := func(label, addJSON, updateJSON string, aclRefID string) {
		addErr := rawSetModify(network, hcn.RequestTypeAdd, addJSON)
		if addErr != nil {
			fmt.Printf("SETPOLICY_DIAG case=%s add=ERR(%v)\n", label, addErr)
			return
		}
		refStatus := "skip"
		if aclRefID != "" {
			refACLs := referencingACLs(acls, v.index, aclRefID, "")
			if err := v2Apply(endpoint, hcn.RequestTypeUpdate, settings(refACLs)); err != nil {
				refStatus = fmt.Sprintf("v2_ERR(%v)", err)
			} else if err := v1Apply(endpoint, refACLs); err != nil {
				refStatus = fmt.Sprintf("v2_OK_v1_ERR(%v)", err)
			} else {
				refStatus = "v2_OK_v1_OK"
			}
		}
		updStatus := "skip"
		if updateJSON != "" {
			if err := rawSetModify(network, hcn.RequestTypeUpdate, updateJSON); err != nil {
				updStatus = fmt.Sprintf("ERR(%v)", err)
			} else {
				updStatus = "OK"
			}
		}
		if aclRefID != "" {
			_ = v2Apply(endpoint, hcn.RequestTypeUpdate, settings(acls))
			_ = v1Apply(endpoint, acls)
		}
		remErr := rawSetModify(network, hcn.RequestTypeRemove, addJSON)
		remStatus := "OK"
		if remErr != nil {
			remStatus = fmt.Sprintf("ERR(%v)", remErr)
		}
		fmt.Printf("SETPOLICY_DIAG case=%s add=OK acl_ref=%s update=%s remove=%s\n", label, refStatus, updStatus, remStatus)
	}

	tryRaw("v4_policytype_bare",
		`{"Id":"calico-diag-v4","Name":"calico-diag-v4","PolicyType":"IPSET","Values":"192.0.2.1,203.0.113.1"}`,
		`{"Id":"calico-diag-v4","Name":"calico-diag-v4","PolicyType":"IPSET","Values":"192.0.2.1,203.0.113.1,203.0.113.2"}`,
		"calico-diag-v4")
	tryRaw("v4_legacy_type_key",
		`{"Id":"calico-diag-leg","Name":"calico-diag-leg","Type":"IPSET","Values":"192.0.2.1"}`,
		"", "")
	tryRaw("v4_uuid36_id",
		`{"Id":"6a7cd0de-4f37-4c4f-9d77-4a4c1bd51e57","Name":"acl-rewrite-probe","PolicyType":"IPSET","Values":"192.0.2.2"}`,
		"", "6a7cd0de-4f37-4c4f-9d77-4a4c1bd51e57")
	tryRaw("v4_cidr_prefix",
		`{"Id":"calico-diag-cidr","Name":"calico-diag-cidr","PolicyType":"IPSET","Values":"192.0.2.1,198.51.100.0/24"}`,
		"", "calico-diag-cidr")
	tryRaw("v4_cidr_slash32",
		`{"Id":"calico-diag-s32","Name":"calico-diag-s32","PolicyType":"IPSET","Values":"192.0.2.1/32,198.51.100.0/24"}`,
		"", "calico-diag-s32")
	tryRaw("v4_empty_values",
		`{"Id":"calico-diag-empty","Name":"calico-diag-empty","PolicyType":"IPSET","Values":""}`,
		`{"Id":"calico-diag-empty","Name":"calico-diag-empty","PolicyType":"IPSET","Values":"192.0.2.1"}`,
		"calico-diag-empty")
	tryRaw("v6_policytype_bare",
		`{"Id":"calico-diag-v6","Name":"calico-diag-v6","PolicyType":"IPSET","Values":"2001:db8:ac1::1,2001:db8:ac1::2"}`,
		`{"Id":"calico-diag-v6","Name":"calico-diag-v6","PolicyType":"IPSET","Values":"2001:db8:ac1::1"}`,
		"calico-diag-v6")
	tryRaw("v6_cidr_prefix",
		`{"Id":"calico-diag-v6c","Name":"calico-diag-v6c","PolicyType":"IPSET","Values":"2001:db8:ac1::/64"}`,
		"", "calico-diag-v6c")

	// Test multiple sets on a single ACL rule (comma-separated vs NESTEDIPSET).
	sA := `{"Id":"calico-diag-a","Name":"calico-diag-a","PolicyType":"IPSET","Values":"192.0.2.1"}`
	sB := `{"Id":"calico-diag-b","Name":"calico-diag-b","PolicyType":"IPSET","Values":"203.0.113.1"}`
	if err := rawSetModify(network, hcn.RequestTypeAdd, sA, sB); err != nil {
		fmt.Printf("SETPOLICY_DIAG case=multi_set_pair add=ERR(%v)\n", err)
	} else {
		commaACLs := referencingACLs(acls, v.index, "calico-diag-a,calico-diag-b", "")
		commaStatus := "OK"
		if err := v2Apply(endpoint, hcn.RequestTypeUpdate, settings(commaACLs)); err != nil {
			commaStatus = fmt.Sprintf("ERR(%v)", err)
		}
		_ = v2Apply(endpoint, hcn.RequestTypeUpdate, settings(acls))
		_ = v1Apply(endpoint, acls)
		fmt.Printf("SETPOLICY_DIAG case=multi_set_comma_acl acl_ref=%s\n", commaStatus)

		nestedJSON := `{"Id":"calico-diag-nest","Name":"calico-diag-nest","PolicyType":"NESTEDIPSET","Values":"calico-diag-a,calico-diag-b"}`
		if err := rawSetModify(network, hcn.RequestTypeAdd, nestedJSON); err != nil {
			fmt.Printf("SETPOLICY_DIAG case=nested_ipset add=ERR(%v)\n", err)
		} else {
			nestACLs := referencingACLs(acls, v.index, "calico-diag-nest", "")
			nestStatus := "v2_OK"
			if err := v2Apply(endpoint, hcn.RequestTypeUpdate, settings(nestACLs)); err != nil {
				nestStatus = fmt.Sprintf("v2_ERR(%v)", err)
			} else if err := v1Apply(endpoint, nestACLs); err != nil {
				nestStatus = fmt.Sprintf("v2_OK_v1_ERR(%v)", err)
			} else {
				nestStatus = "v2_OK_v1_OK"
			}
			_ = v2Apply(endpoint, hcn.RequestTypeUpdate, settings(acls))
			_ = v1Apply(endpoint, acls)
			_ = rawSetModify(network, hcn.RequestTypeRemove, nestedJSON)
			fmt.Printf("SETPOLICY_DIAG case=nested_ipset add=OK acl_ref=%s\n", nestStatus)
		}
		_ = rawSetModify(network, hcn.RequestTypeRemove, sA, sB)
	}
}

func runIngressSetHold(network *hcn.HostComputeNetwork, endpoint string, acls []hcsshim.ACLPolicy, peerCIDR, field, port string, hold time.Duration, restore *func()) error {
	peer, _, err := member(peerCIDR)
	if err != nil {
		return err
	}
	const ingSetID = "calico-diag-ing"
	baseJSON := fmt.Sprintf(`{"Id":%q,"Name":%q,"PolicyType":"IPSET","Values":"203.0.113.1"}`, ingSetID, ingSetID)
	withPeerJSON := fmt.Sprintf(`{"Id":%q,"Name":%q,"PolicyType":"IPSET","Values":"203.0.113.1,%s"}`, ingSetID, ingSetID, peer)
	if err := rawSetModify(network, hcn.RequestTypeAdd, baseJSON); err != nil {
		return fmt.Errorf("create ingress SetPolicy: %w", err)
	}
	prev := *restore
	*restore = func() {
		prev()
		_ = rawSetModify(network, hcn.RequestTypeRemove, baseJSON)
	}
	allowRule := hcn.AclPolicySetting{
		Protocols:  "6",
		Action:     hcn.ActionTypeAllow,
		Direction:  hcn.DirectionTypeIn,
		LocalPorts: port,
		RuleType:   hcn.RuleTypeSwitch,
		Priority:   200,
	}
	if field == "LocalAddresses" {
		allowRule.LocalAddresses = ingSetID
	} else {
		allowRule.RemoteAddresses = ingSetID
	}
	blockRule := hcn.AclPolicySetting{
		Protocols:  "6",
		Action:     hcn.ActionTypeBlock,
		Direction:  hcn.DirectionTypeIn,
		LocalPorts: port,
		RuleType:   hcn.RuleTypeSwitch,
		Priority:   201,
	}
	combined := append([]hcn.AclPolicySetting{allowRule, blockRule}, settings(acls)...)
	if err := v2Apply(endpoint, hcn.RequestTypeUpdate, combined); err != nil {
		return fmt.Errorf("apply ingress SetPolicy ACL (%s): %w", field, err)
	}
	phase := func(name string) {
		fmt.Printf("PHASE %s %s\n", name, time.Now().UTC().Format("2006-01-02T15:04:05.000Z"))
	}
	phase("old")
	time.Sleep(hold)
	if err := rawSetModify(network, hcn.RequestTypeUpdate, withPeerJSON); err != nil {
		return fmt.Errorf("update ingress SetPolicy (+peer): %w", err)
	}
	phase("overlap")
	time.Sleep(hold)
	if err := rawSetModify(network, hcn.RequestTypeUpdate, baseJSON); err != nil {
		return fmt.Errorf("update ingress SetPolicy (-peer): %w", err)
	}
	phase("new")
	time.Sleep(hold)
	phase("done")
	return nil
}

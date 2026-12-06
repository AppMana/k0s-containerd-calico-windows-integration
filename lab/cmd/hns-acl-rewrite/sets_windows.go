//go:build windows

package main

import (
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

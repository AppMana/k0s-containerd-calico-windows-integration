package main

// The setpolicy methods keep the varied rule's addresses in HNS IP sets
// (network SetPolicies of type IPSET, HNS 13.0 and later) that the endpoint's
// ACLs name by ID, and vary only the sets' members. This file holds the parts
// that do not call HNS.

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/Microsoft/hcsshim"
)

const (
	setIDv4 = "acl-rewrite-probe-v4"
	setIDv6 = "acl-rewrite-probe-v6"
)

// Set padding comes from documentation ranges that no workload uses.
var (
	padV4 = netip.MustParseAddr("203.0.113.0")
	padV6 = netip.MustParseAddr("2001:db8:ac1::")
)

// parseSetMethod splits "setpolicy-members/v2" (or "setpolicy-members-v4/v2",
// "setpolicy-ingress/LocalAddresses") into the method kind and suffix.
func parseSetMethod(method string) (kind, api string, ok bool) {
	kind, api, found := strings.Cut(method, "/")
	if !found {
		return "", "", false
	}
	if kind == "setpolicy-ingress" && (api == "LocalAddresses" || api == "RemoteAddresses") {
		return kind, api, true
	}
	if (kind == "setpolicy-members" || kind == "setpolicy-hold" ||
		kind == "setpolicy-members-v4" || kind == "setpolicy-hold-v4") && (api == "v1" || api == "v2") {
		return kind, api, true
	}
	return "", "", false
}

type families struct{ v4, v6 bool }

func parseFamilies(s string) (families, error) {
	var f families
	for _, part := range strings.Split(s, ",") {
		switch {
		case part == "4" && !f.v4:
			f.v4 = true
		case part == "6" && !f.v6:
			f.v6 = true
		default:
			return families{}, fmt.Errorf("families %q: want 4, 6 or 4,6", s)
		}
	}
	return f, nil
}

// member is how a set holds an address: a host address bare, a wider prefix
// as a CIDR.
func member(cidr string) (string, bool, error) {
	if p, err := netip.ParsePrefix(cidr); err == nil {
		if p.IsSingleIP() {
			return p.Addr().String(), p.Addr().Is6(), nil
		}
		return p.Masked().String(), p.Addr().Is6(), nil
	}
	a, err := netip.ParseAddr(cidr)
	if err != nil {
		return "", false, fmt.Errorf("%q is neither an address nor a prefix", cidr)
	}
	return a.String(), a.Is6(), nil
}

// paddedMembers is the rule's addresses as set members, filled with unused
// documentation addresses up to size.
func paddedMembers(addresses []string, v6 bool, size int) ([]string, error) {
	var out []string
	for _, a := range addresses {
		m, is6, err := member(a)
		if err != nil {
			return nil, err
		}
		if is6 != v6 {
			return nil, fmt.Errorf("%s does not belong in an IPv%s set", a, map[bool]string{false: "4", true: "6"}[v6])
		}
		out = append(out, m)
	}
	if len(out) > size {
		return nil, fmt.Errorf("%d rule addresses exceed the set size %d", len(out), size)
	}
	next := padV4
	if v6 {
		next = padV6
	}
	for len(out) < size {
		next = next.Next()
		if !slices.Contains(out, next.String()) {
			out = append(out, next.String())
		}
	}
	return out, nil
}

// withMember is members plus extra when add is set, without changing members.
func withMember(members []string, extra string, add bool) []string {
	out := slices.Clone(members)
	if add {
		out = append(out, extra)
	}
	return out
}

type setSpec struct {
	ID      string
	Members []string
}

// The HCN schema of a network SetPolicy request; hcn.SetPolicySetting and
// hcn.PolicyNetworkRequest marshal the same way but build only on Windows.
type setPolicySetting struct {
	Id     string
	Name   string
	Type   string `json:"PolicyType"`
	Values string
}

type networkPolicy struct {
	Type     string
	Settings json.RawMessage
}

func setPolicyRequest(sets []setSpec) ([]byte, error) {
	var req struct{ Policies []networkPolicy }
	for _, s := range sets {
		raw, err := json.Marshal(setPolicySetting{Id: s.ID, Name: s.ID, Type: "IPSET", Values: strings.Join(s.Members, ",")})
		if err != nil {
			return nil, err
		}
		req.Policies = append(req.Policies, networkPolicy{Type: "SetPolicy", Settings: raw})
	}
	return json.Marshal(req)
}

// referencingACLs replaces the varied rule's addresses with the IPv4 set and
// adds the same rule for the IPv6 set; an empty ID leaves that family out.
func referencingACLs(acls []hcsshim.ACLPolicy, index int, v4ID, v6ID string) []hcsshim.ACLPolicy {
	out := slices.Clone(acls)
	varied := out[index]
	switch {
	case v4ID != "":
		out[index].RemoteAddresses = v4ID
		if v6ID != "" {
			v6 := varied
			v6.RemoteAddresses = v6ID
			out = append(out, v6)
		}
	case v6ID != "":
		out[index].RemoteAddresses = v6ID
	}
	return out
}

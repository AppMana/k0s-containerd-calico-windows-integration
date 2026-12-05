//go:build windows

// hns-acl-rewrite re-applies a workload endpoint's ACLs through one HNS
// mechanism at a fixed interval, so a probe holding connections through that
// endpoint shows whether the mechanism disturbs established flows.
//
// Methods:
//
//	v1-same     HNS v1 endpoint POST with the endpoint's current ACLs (what Felix sends when nothing changed)
//	v1-changed  HNS v1 endpoint POST alternating one extra unrelated remote address (what Felix sends on an IP set change)
//	v2-update   HCN ModifyEndpointSettings Policy/Update with the same alternating ACLs
//	set-member  ACLs reference an HCN SetPolicy on the network; only the set's membership alternates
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
	setID        = "6a7cd0de-4f37-4c4f-9d77-4a4c1bd51e57"
)

func main() {
	ip := flag.String("ip", "", "workload IPv4 address of the endpoint")
	method := flag.String("method", "", "v1-same, v1-changed, v2-update or set-member")
	count := flag.Int("count", 60, "rewrites to perform")
	interval := flag.Duration("interval", 3*time.Second, "time between rewrites")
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
	if *method == "set-member" {
		if err := setMembers(network, []string{"192.0.2.2"}, hcn.RequestTypeAdd); err != nil {
			log.Fatalf("create SetPolicy: %v", err)
		}
		defer setMembers(network, nil, hcn.RequestTypeRemove)
		if err := v2Update(endpoint.Id, withRemote(acls, setID)); err != nil {
			log.Fatalf("reference SetPolicy from ACL: %v", err)
		}
	}
	fmt.Printf("endpoint=%s network=%s method=%s acls=%d\n", endpoint.Id, network.Name, *method, len(acls))
	for i := 0; i < *count; i++ {
		alternate := i%2 == 1
		start := time.Now().UTC()
		switch *method {
		case "v1-same":
			err = v1Apply(endpoint.Id, acls)
		case "v1-changed":
			err = v1Apply(endpoint.Id, maybeExtra(acls, alternate))
		case "v2-update":
			err = v2Update(endpoint.Id, maybeExtra(acls, alternate))
		case "set-member":
			members := []string{"192.0.2.2"}
			if alternate {
				members = append(members, "192.0.2.3")
			}
			err = setMembers(network, members, hcn.RequestTypeUpdate)
		default:
			log.Fatalf("unknown method %q", *method)
		}
		took := time.Since(start)
		if err != nil {
			fmt.Printf("REWRITE %s %s err=%v\n", start.Format("15:04:05.000"), took, err)
		} else {
			fmt.Printf("REWRITE %s %s\n", start.Format("15:04:05.000"), took)
		}
		time.Sleep(*interval)
	}
	// Leave the endpoint with the ACLs it started with.
	if err := v1Apply(endpoint.Id, acls); err != nil {
		log.Fatal(err)
	}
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

// The extra address goes on a rule that already names remote addresses, so
// the rule set's meaning for real traffic is unchanged.
func maybeExtra(acls []hcsshim.ACLPolicy, extra bool) []hcsshim.ACLPolicy {
	out := append([]hcsshim.ACLPolicy(nil), acls...)
	if !extra {
		return out
	}
	for i := range out {
		if out[i].RemoteAddresses != "" && !strings.Contains(out[i].RemoteAddresses, ":") {
			out[i].RemoteAddresses += "," + extraAddress
			return out
		}
	}
	log.Fatal("no IPv4 rule with remote addresses to vary")
	return nil
}

// A single block rule on the set keeps the real allow rules in place.
func withRemote(acls []hcsshim.ACLPolicy, set string) []hcsshim.ACLPolicy {
	out := append([]hcsshim.ACLPolicy(nil), acls...)
	return append(out, hcsshim.ACLPolicy{Type: hcsshim.ACL, Action: hcsshim.Block, Direction: hcsshim.Out,
		RuleType: hcsshim.Switch, Priority: 100, RemoteAddresses: set, Protocols: "256"})
}

func v1Apply(id string, acls []hcsshim.ACLPolicy) error {
	endpoint := &hcsshim.HNSEndpoint{Id: id}
	policies := make([]*hcsshim.ACLPolicy, len(acls))
	for i := range acls {
		policies[i] = &acls[i]
	}
	return endpoint.ApplyACLPolicy(policies...)
}

func v2Update(id string, acls []hcsshim.ACLPolicy) error {
	var policies []hcn.EndpointPolicy
	for _, acl := range acls {
		protocols := acl.Protocols
		if protocols == "" && acl.Protocol != 0 {
			protocols = strconv.Itoa(int(acl.Protocol))
		}
		settings, err := json.Marshal(hcn.AclPolicySetting{
			Protocols: protocols, Action: hcn.ActionType(acl.Action), Direction: hcn.DirectionType(acl.Direction),
			LocalAddresses: acl.LocalAddresses, RemoteAddresses: acl.RemoteAddresses,
			LocalPorts: acl.LocalPorts, RemotePorts: acl.RemotePorts,
			RuleType: hcn.RuleType(acl.RuleType), Priority: acl.Priority,
		})
		if err != nil {
			return err
		}
		policies = append(policies, hcn.EndpointPolicy{Type: hcn.ACL, Settings: settings})
	}
	request, err := json.Marshal(hcn.PolicyEndpointRequest{Policies: policies})
	if err != nil {
		return err
	}
	return hcn.ModifyEndpointSettings(id, &hcn.ModifyEndpointSettingRequest{
		ResourceType: hcn.EndpointResourceTypePolicy, RequestType: hcn.RequestTypeUpdate, Settings: request,
	})
}

func setMembers(network *hcn.HostComputeNetwork, members []string, request hcn.RequestType) error {
	settings, err := json.Marshal(hcn.SetPolicySetting{Id: setID, Name: "acl-rewrite-probe", Type: hcn.SetPolicyTypeIpSet, Values: strings.Join(members, ",")})
	if err != nil {
		return err
	}
	policy := hcn.PolicyNetworkRequest{Policies: []hcn.NetworkPolicy{{Type: hcn.SetPolicy, Settings: settings}}}
	switch request {
	case hcn.RequestTypeAdd:
		return network.AddPolicy(policy)
	case hcn.RequestTypeRemove:
		return network.RemovePolicy(policy)
	}
	body, err := json.Marshal(policy)
	if err != nil {
		return err
	}
	return network.ModifyNetworkSettings(&hcn.ModifyNetworkSettingRequest{
		ResourceType: hcn.NetworkResourceTypePolicy, RequestType: request, Settings: body,
	})
}

func init() {
	log.SetOutput(os.Stderr)
}

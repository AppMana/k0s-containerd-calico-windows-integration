package main

import (
	"strings"
	"testing"

	"github.com/Microsoft/hcsshim"
)

func TestParseSetMethod(t *testing.T) {
	for _, tc := range []struct {
		method, kind, api string
		ok                bool
	}{
		{"setpolicy-members/v1", "setpolicy-members", "v1", true},
		{"setpolicy-members/v2", "setpolicy-members", "v2", true},
		{"setpolicy-hold/v2", "setpolicy-hold", "v2", true},
		{"setpolicy-members-v4/v2", "setpolicy-members-v4", "v2", true},
		{"setpolicy-hold-v4/v2", "setpolicy-hold-v4", "v2", true},
		{"setpolicy-ingress/LocalAddresses", "setpolicy-ingress", "LocalAddresses", true},
		{"setpolicy-ingress/RemoteAddresses", "setpolicy-ingress", "RemoteAddresses", true},
		{"setpolicy-ingress/Other", "", "", false},
		{"setpolicy-members", "", "", false},
		{"setpolicy-members/v3", "", "", false},
		{"v1-changed", "", "", false},
	} {
		kind, api, ok := parseSetMethod(tc.method)
		if kind != tc.kind || api != tc.api || ok != tc.ok {
			t.Errorf("parseSetMethod(%q) = %q %q %v, want %q %q %v", tc.method, kind, api, ok, tc.kind, tc.api, tc.ok)
		}
	}
}

func TestParseFamilies(t *testing.T) {
	for in, want := range map[string]string{"4": "4", "6": "6", "4,6": "46", "6,4": "46"} {
		f, err := parseFamilies(in)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		got := ""
		if f.v4 {
			got += "4"
		}
		if f.v6 {
			got += "6"
		}
		if got != want {
			t.Errorf("parseFamilies(%q) = %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"", "5", "4,4", "4,"} {
		if _, err := parseFamilies(bad); err == nil {
			t.Errorf("parseFamilies(%q) accepted", bad)
		}
	}
}

func TestPaddedMembersKeepsRuleAddressesAndFillsToSize(t *testing.T) {
	got, err := paddedMembers([]string{"192.0.2.1/32", "10.0.0.0/8"}, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	want := "192.0.2.1,10.0.0.0/8,203.0.113.1,203.0.113.2,203.0.113.3"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v, want %s", got, want)
	}
}

func TestPaddedMembersIPv6(t *testing.T) {
	got, err := paddedMembers(nil, true, 2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "2001:db8:ac1::1,2001:db8:ac1::2" {
		t.Fatalf("got %v", got)
	}
}

func TestPaddedMembersSkipsAddressesAlreadyPresent(t *testing.T) {
	got, err := paddedMembers([]string{"203.0.113.1/32"}, false, 2)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "203.0.113.1,203.0.113.2" {
		t.Fatalf("got %v", got)
	}
}

func TestPaddedMembersRejectsOversizedOrWrongFamily(t *testing.T) {
	if _, err := paddedMembers([]string{"192.0.2.1/32", "192.0.2.2/32"}, false, 1); err == nil {
		t.Error("accepted more rule addresses than the set size")
	}
	if _, err := paddedMembers([]string{"2001:db8::1/128"}, false, 3); err == nil {
		t.Error("accepted an IPv6 address in an IPv4 set")
	}
	if _, err := paddedMembers([]string{"192.0.2.1/32"}, true, 3); err == nil {
		t.Error("accepted an IPv4 address in an IPv6 set")
	}
}

func TestWithMember(t *testing.T) {
	base := []string{"a", "b"}
	if got := strings.Join(withMember(base, "c", true), ","); got != "a,b,c" {
		t.Errorf("addition: %s", got)
	}
	if got := strings.Join(withMember(base, "c", false), ","); got != "a,b" {
		t.Errorf("removal: %s", got)
	}
	if strings.Join(base, ",") != "a,b" {
		t.Error("withMember modified its input")
	}
}

func TestSetPolicyRequestMatchesHCNSchema(t *testing.T) {
	body, err := setPolicyRequest([]setSpec{
		{ID: "acl-rewrite-probe-v4", Members: []string{"192.0.2.1", "203.0.113.1"}},
		{ID: "acl-rewrite-probe-v6", Members: []string{"2001:db8:ac1::1"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"Policies":[` +
		`{"Type":"SetPolicy","Settings":{"Id":"acl-rewrite-probe-v4","Name":"acl-rewrite-probe-v4","PolicyType":"IPSET","Values":"192.0.2.1,203.0.113.1"}},` +
		`{"Type":"SetPolicy","Settings":{"Id":"acl-rewrite-probe-v6","Name":"acl-rewrite-probe-v6","PolicyType":"IPSET","Values":"2001:db8:ac1::1"}}]}`
	if string(body) != want {
		t.Fatalf("got  %s\nwant %s", body, want)
	}
}

func TestReferencingACLsNamesTheSetsOnTheVariedRule(t *testing.T) {
	acls := []hcsshim.ACLPolicy{
		{Type: hcsshim.ACL, Action: hcsshim.Allow, Direction: hcsshim.Out, RemoteAddresses: "192.0.2.1/32", RemotePorts: "9002", Protocols: "6", Priority: 1000},
		{Type: hcsshim.ACL, Action: hcsshim.Block, Direction: hcsshim.Out, RemotePorts: "9002", Protocols: "6", Priority: 1001},
	}
	got := referencingACLs(acls, 0, "acl-rewrite-probe-v4", "acl-rewrite-probe-v6")
	if len(got) != 3 {
		t.Fatalf("got %d ACLs, want 3", len(got))
	}
	if got[0].RemoteAddresses != "acl-rewrite-probe-v4" {
		t.Errorf("varied rule names %q", got[0].RemoteAddresses)
	}
	v6 := got[2]
	if v6.RemoteAddresses != "acl-rewrite-probe-v6" || v6.Priority != 1000 || v6.RemotePorts != "9002" ||
		v6.Action != hcsshim.Allow || v6.Direction != hcsshim.Out || v6.Protocols != "6" {
		t.Errorf("IPv6 rule %+v", v6)
	}
	if acls[0].RemoteAddresses != "192.0.2.1/32" || len(acls) != 2 {
		t.Error("referencingACLs modified its input")
	}
	if only4 := referencingACLs(acls, 0, "acl-rewrite-probe-v4", ""); len(only4) != 2 {
		t.Errorf("IPv4 only: got %d ACLs, want 2", len(only4))
	}
	if only6 := referencingACLs(acls, 0, "", "acl-rewrite-probe-v6"); len(only6) != 2 || only6[0].RemoteAddresses != "acl-rewrite-probe-v6" {
		t.Errorf("IPv6 only: %+v", only6)
	}
}

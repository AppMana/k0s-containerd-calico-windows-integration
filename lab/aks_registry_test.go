package main

import (
	"strings"
	"testing"
)

func TestAKSRegistrySourceIsPinned(t *testing.T) {
	if err := verifyAKSRegistrySource(); err != nil {
		t.Fatal(err)
	}
}

func TestAKSRegistryKeysForServer2022AreEveryMatchingEntry(t *testing.T) {
	keys, err := aksRegistryKeys(aksWindowsSettings, "2022-containerd")
	if err != nil {
		t.Fatal(err)
	}
	// At AgentBaker 05dbc9ce: 76 entries, 5 of them for 2025* only.
	if len(keys) != 71 {
		t.Fatalf("%d keys, want 71", len(keys))
	}
	want := map[string]string{
		`HKLM:\SYSTEM\CurrentControlSet\Services\hns\State|HnsAclUpdateChange`:                        "1",
		`HKLM:\SYSTEM\CurrentControlSet\Services\hns\State|HNSUpdatePolicyForEndpointChange`:          "1",
		`HKLM:\SYSTEM\CurrentControlSet\Services\hns\State|HnsNpmRefresh`:                             "1",
		`HKLM:\SYSTEM\CurrentControlSet\Services\VfpExt\Parameters|VfpNotReuseTcpOneWayFlowIsEnabled`: "1",
		`HKLM:\SYSTEM\CurrentControlSet\Services\hns\State|EnableCompartmentNamespace`:                "1",
		`HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides|140377743`:     "0",
	}
	got := map[string]string{}
	for _, k := range keys {
		if k.Type != "DWORD" {
			t.Errorf("%s|%s has type %s", k.Path, k.Name, k.Type)
		}
		got[k.Path+"|"+k.Name] = k.Value
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got[`HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides|1861198479`]; ok {
		t.Error("included a 2025-only override")
	}
}

func TestAKSRegistrySKUMatchFollowsPowerShellLike(t *testing.T) {
	for _, tc := range []struct {
		sku, pattern string
		match        bool
	}{
		{"2022-containerd", "*", true},
		{"2022-containerd", "2022*", true},
		{"2022-containerd", "2025*", false},
		{"2022-CONTAINERD", "2022-containerd", true},
		{"2022-containerd", "2022-container?", true},
		{"2022-containerd", "20[12]2*", true},
	} {
		got, err := skuLike(tc.sku, tc.pattern)
		if err != nil || got != tc.match {
			t.Errorf("skuLike(%q, %q) = %v %v, want %v", tc.sku, tc.pattern, got, err, tc.match)
		}
	}
}

func TestAKSRegistryScriptSetsAndVerifiesEveryKey(t *testing.T) {
	keys := []registryKey{
		{Path: `HKLM:\SYSTEM\CurrentControlSet\Services\hns\State`, Name: "HnsAclUpdateChange", Value: "1", Type: "DWORD"},
		{Path: `HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides`, Name: "140377743", Value: "0", Type: "DWORD"},
	}
	script, err := aksRegistryScript(keys)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`New-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\hns\State' -Name 'HnsAclUpdateChange' -PropertyType DWord -Value 1 -Force`,
		`New-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides' -Name '140377743' -PropertyType DWord -Value 0 -Force`,
		`if (!(Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides')) { New-Item -Path 'HKLM:\SYSTEM\CurrentControlSet\Policies\Microsoft\FeatureManagement\Overrides' -Force | Out-Null }`,
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %s\n%s", want, script)
		}
	}
	verify := aksRegistryVerifyScript(keys)
	for _, want := range []string{
		`(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\hns\State' -Name 'HnsAclUpdateChange' -ErrorAction Stop).'HnsAclUpdateChange' -ne 1`,
		`"verified 2"`,
	} {
		if !strings.Contains(verify, want) {
			t.Errorf("verify script lacks %s\n%s", want, verify)
		}
	}
	if _, err := aksRegistryScript([]registryKey{{Path: `HKLM:\X`, Name: "a", Value: "1", Type: "STRING"}}); err == nil {
		t.Error("accepted a non-DWORD key")
	}
	if _, err := aksRegistryScript([]registryKey{{Path: `HKLM:\X'`, Name: "a", Value: "1", Type: "DWORD"}}); err == nil {
		t.Error("accepted a quote in a path")
	}
}

func TestAKSRegistryToggle(t *testing.T) {
	t.Setenv("LABCONTAINERS_WINDOWS_AKS_REGISTRY", "")
	if sku, err := aksRegistryToggle(); sku != "" || err != nil {
		t.Fatalf("unset: %q %v", sku, err)
	}
	t.Setenv("LABCONTAINERS_WINDOWS_AKS_REGISTRY", "2022-containerd")
	if sku, err := aksRegistryToggle(); sku != "2022-containerd" || err != nil {
		t.Fatalf("set: %q %v", sku, err)
	}
	t.Setenv("LABCONTAINERS_WINDOWS_AKS_REGISTRY", "2025-containerd")
	if _, err := aksRegistryToggle(); err == nil {
		t.Fatal("accepted a SKU the lab image is not")
	}
}

func TestApplyAKSRegistryWritesRebootsThenVerifies(t *testing.T) {
	var calls []string
	run := func(script string) (string, error) {
		switch {
		case strings.Contains(script, "New-ItemProperty"):
			calls = append(calls, "write")
			return "set 71\r\n", nil
		case strings.Contains(script, "Get-ItemProperty"):
			calls = append(calls, "verify")
			return "verified 71\r\n", nil
		}
		t.Fatalf("unexpected script %s", script)
		return "", nil
	}
	reboot := func() error { calls = append(calls, "reboot"); return nil }
	if err := applyAKSRegistry("2022-containerd", run, reboot, t.Logf); err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ",") != "write,reboot,verify" {
		t.Fatalf("calls %v", calls)
	}
}

func TestApplyAKSRegistryRejectsPartialWritesAndVerification(t *testing.T) {
	reboot := func() error { return nil }
	short := func(script string) (string, error) {
		if strings.Contains(script, "New-ItemProperty") {
			return "set 70", nil
		}
		return "verified 71", nil
	}
	if err := applyAKSRegistry("2022-containerd", short, reboot, t.Logf); err == nil {
		t.Error("accepted a partial write")
	}
	unverified := func(script string) (string, error) {
		if strings.Contains(script, "New-ItemProperty") {
			return "set 71", nil
		}
		return "verified 70", nil
	}
	if err := applyAKSRegistry("2022-containerd", unverified, reboot, t.Logf); err == nil {
		t.Error("accepted a partial verification")
	}
	if err := applyAKSRegistry("2030-containerd", short, reboot, t.Logf); err == nil {
		t.Error("accepted a SKU no key matches")
	}
}

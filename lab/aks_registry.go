package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
)

// agentbaker-windows-settings.json is
// vhdbuilder/packer/windows/windows_settings.json from
// https://github.com/Azure/AgentBaker at aksRegistrySource, unmodified. Its
// WindowsRegistryKeys are the HNS, VFP and feature-management settings AKS
// writes into its Windows node images; the lab applies every entry whose
// WindowsSkuMatch matches the requested SKU, the way AgentBaker does.
//
//go:embed agentbaker-windows-settings.json
var aksWindowsSettings []byte

const (
	aksRegistrySource = "05dbc9ce16856286304865f4fc9501ed0964ca68"
	aksRegistrySHA256 = "5b251a207358790dd1d05a9ae524e9ec5324576abcea5066e721d1b67bbc20a5"
	// aksRegistrySKU is the AgentBaker SKU of the lab's Windows Server 2022 image.
	aksRegistrySKU = "2022-containerd"
)

func verifyAKSRegistrySource() error {
	if fmt.Sprintf("%x", sha256.Sum256(aksWindowsSettings)) != aksRegistrySHA256 {
		return fmt.Errorf("AgentBaker windows_settings.json changed without updating its source pin")
	}
	return nil
}

type registryKey struct {
	Comment         string
	WindowsSkuMatch string
	Path            string
	Name            string
	Value           string
	Type            string
}

// skuLike is PowerShell's -Like: a case-insensitive wildcard match with *, ?
// and [] (AgentBaker's components_json_helpers.ps1 uses $windowsSku -Like).
func skuLike(sku, pattern string) (bool, error) {
	return path.Match(strings.ToLower(pattern), strings.ToLower(sku))
}

func aksRegistryKeys(settings []byte, sku string) ([]registryKey, error) {
	var doc struct{ WindowsRegistryKeys []registryKey }
	if err := json.Unmarshal(settings, &doc); err != nil {
		return nil, err
	}
	var out []registryKey
	for _, k := range doc.WindowsRegistryKeys {
		ok, err := skuLike(sku, k.WindowsSkuMatch)
		if err != nil {
			return nil, fmt.Errorf("%s|%s: %w", k.Path, k.Name, err)
		}
		if ok {
			out = append(out, k)
		}
	}
	return out, nil
}

func checkRegistryKey(k registryKey) (uint32, error) {
	if k.Type != "DWORD" {
		return 0, fmt.Errorf("%s|%s: type %s is not DWORD", k.Path, k.Name, k.Type)
	}
	if strings.ContainsAny(k.Path+k.Name, "'\r\n") {
		return 0, fmt.Errorf("%q|%q: quote or line break", k.Path, k.Name)
	}
	v, err := strconv.ParseUint(k.Value, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("%s|%s: value %q: %w", k.Path, k.Name, k.Value, err)
	}
	return uint32(v), nil
}

// aksRegistryScript writes every key, creating missing paths.
func aksRegistryScript(keys []registryKey) (string, error) {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	for _, k := range keys {
		v, err := checkRegistryKey(k)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "if (!(Test-Path -LiteralPath '%s')) { New-Item -Path '%s' -Force | Out-Null }\n", k.Path, k.Path)
		fmt.Fprintf(&b, "New-ItemProperty -LiteralPath '%s' -Name '%s' -PropertyType DWord -Value %d -Force | Out-Null\n", k.Path, k.Name, v)
	}
	fmt.Fprintf(&b, "\"set %d\"\n", len(keys))
	return b.String(), nil
}

// aksRegistryVerifyScript fails unless every key holds its value; run it
// after the reboot that makes HNS and VFP read them.
func aksRegistryVerifyScript(keys []registryKey) string {
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'Stop'\n")
	for _, k := range keys {
		v, _ := checkRegistryKey(k)
		fmt.Fprintf(&b, "if ((Get-ItemProperty -LiteralPath '%s' -Name '%s' -ErrorAction Stop).'%s' -ne %d) { throw '%s|%s is not %d' }\n",
			k.Path, k.Name, k.Name, v, k.Path, k.Name, v)
	}
	fmt.Fprintf(&b, "\"verified %d\"\n", len(keys))
	return b.String()
}

// aksRegistryToggle is the SKU whose AKS settings the lab applies before the
// Windows node joins, or "" for the stock image.
func aksRegistryToggle() (string, error) {
	sku := os.Getenv("LABCONTAINERS_WINDOWS_AKS_REGISTRY")
	if sku != "" && sku != aksRegistrySKU {
		return "", fmt.Errorf("LABCONTAINERS_WINDOWS_AKS_REGISTRY=%q: the lab image is %s", sku, aksRegistrySKU)
	}
	return sku, nil
}

// applyAKSRegistry writes the SKU's AKS settings, reboots so HNS and VFP read
// them at start, and verifies every value after the reboot.
func applyAKSRegistry(sku string, run func(script string) (string, error), reboot func() error, logf func(string, ...any)) error {
	if err := verifyAKSRegistrySource(); err != nil {
		return err
	}
	keys, err := aksRegistryKeys(aksWindowsSettings, sku)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return fmt.Errorf("no AgentBaker registry keys match %s", sku)
	}
	script, err := aksRegistryScript(keys)
	if err != nil {
		return err
	}
	out, err := run(script)
	if err != nil {
		return fmt.Errorf("AKS registry: %w", err)
	}
	if strings.TrimSpace(out) != fmt.Sprintf("set %d", len(keys)) {
		return fmt.Errorf("AKS registry script reported %q", out)
	}
	if err := reboot(); err != nil {
		return err
	}
	out, err = run(aksRegistryVerifyScript(keys))
	if err != nil {
		return fmt.Errorf("AKS registry after reboot: %w", err)
	}
	if strings.TrimSpace(out) != fmt.Sprintf("verified %d", len(keys)) {
		return fmt.Errorf("AKS registry verification reported %q", out)
	}
	logf("AKS_REGISTRY sku=%s keys=%d agentbaker=%s settings_sha256=%s", sku, len(keys), aksRegistrySource, aksRegistrySHA256)
	return nil
}

package main

import (
	"context"
	"fmt"
	"strings"

	matrix "github.com/appmana/labcontainers/pkg/kubernetes"
)

type qualificationTuple struct {
	Linux         matrix.Selection
	WindowsBinary matrix.ArtifactPin
}

const qualificationK0sSource = "8140236aec9d4ad9c359951f199e2f7bb11b4002"
const qualificationK0sVersion = "v1.36.4+k0s.1.appmana.8140236"
const qualificationVyOSSource = "8f7593029cca7ff8e84765073a5a2aecfe89bb5e"
const qualificationVyOSDiskSHA256 = "6099a819d9085fdaf48ac45d14c73de59558e39fb547e9ec63c5f8c4dcec4a31"
const qualificationVyOSWLBTemplateSHA256 = "f6c5038ac510443ad4218db6f1f01dcca2cee56d6a1a42ca53aa00fd085c6557"

var qualificationCalicoWindowsSource = qualificationNetworkRelease.CalicoWindowsNode.SourceRevision
var qualificationCalicoWindowsDigest = strings.Split(qualificationNetworkRelease.CalicoWindowsNode.Reference, "@sha256:")[1]

// These are built artifact identities, not claims that a network gate passed.
func qualificationCandidate(cni matrix.CNI) qualificationTuple {
	tuple := qualificationTuple{
		Linux: matrix.Selection{Distribution: matrix.DistributionK0s, KubernetesVersion: "1.36.4", CNI: cni, WindowsWorkers: true,
			DistributionBinary: matrix.ArtifactPin{Version: qualificationK0sVersion, SHA256: "c3354a98be97d8c1898c05446850d54c22d513f6cde06e30849e8d7f422ea557", SourceRevision: qualificationK0sSource}},
		WindowsBinary: matrix.ArtifactPin{Version: qualificationK0sVersion, SHA256: "24f6dbc1a1f67dae6e973b684ae919153bca1c72d315df01cfd56bf0adec6f4e", SourceRevision: qualificationK0sSource},
	}
	// Both lanes preserve the legacy Windows Traefik replacement fix as well
	// as the BGP renderer and Windows strict-IPAM-affinity fixes.
	// The legacy appmana.1 executable is not vanilla;
	// neither relabel it nor substitute the BGP-only build that drops its fix.
	if cni == matrix.CNICalicoBGP {
		tuple.Linux.WindowsBGP = &matrix.WindowsBGPCapability{GeneratorSourceRevision: qualificationK0sSource,
			RRASTooling:        matrix.ArtifactPin{Version: "rras-prerequisites-v1", SHA256: rrasSHA256, SourceRevision: rrasSource},
			CalicoWindowsImage: matrix.ArtifactPin{Version: "calico-windows-" + qualificationCalicoWindowsSource[:10], SHA256: qualificationCalicoWindowsDigest, SourceRevision: qualificationCalicoWindowsSource}}
	}
	return tuple
}

func readQualificationTuple(getenv func(string) string) (qualificationTuple, error) {
	cni := matrix.CNICalicoVXLAN
	if value := getenv("LABCONTAINERS_KUBERNETES_CNI"); value != "" {
		cni = matrix.CNI(value)
	}
	tuple := qualificationCandidate(cni)
	switch mode := getenv("LABCONTAINERS_K0S_DEPLOYMENT"); mode {
	case "", "patched-generator":
	case "stock-declarative":
		if err := useStockBGP(&tuple); err != nil {
			return tuple, err
		}
	default:
		return tuple, fmt.Errorf("unknown k0s deployment mode %q", mode)
	}
	candidate, err := readK0sCandidate(context.Background(), getenv)
	if err != nil {
		return tuple, fmt.Errorf("k0s candidate: %w", err)
	}
	if candidate != nil {
		if err := candidate.apply(&tuple); err != nil {
			return tuple, err
		}
	}
	if cni == matrix.CNICalicoBGP {
		if err := verifyRRASSource(); err != nil {
			return tuple, err
		}
	}
	if value := getenv("LABCONTAINERS_KUBERNETES_DISTRIBUTION"); value != "" {
		tuple.Linux.Distribution = matrix.Distribution(value)
	}
	if value := getenv("LABCONTAINERS_KUBERNETES_VERSION"); value != "" {
		tuple.Linux.KubernetesVersion = value
	}
	if err := tuple.Linux.Validate(); err != nil {
		return tuple, err
	}
	windows := tuple.Linux
	windows.DistributionBinary = tuple.WindowsBinary
	if err := windows.Validate(); err != nil {
		return tuple, fmt.Errorf("Windows distribution artifact: %w", err)
	}
	return tuple, nil
}

func verifyQualificationDigest(pin matrix.ArtifactPin, output string) error {
	fields := strings.Fields(output)
	if len(fields) != 2 || !strings.EqualFold(fields[0], pin.SHA256) {
		return fmt.Errorf("distribution artifact checksum mismatch for %s: %q", pin.Version, output)
	}
	return nil
}

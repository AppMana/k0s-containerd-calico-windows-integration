package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/appmana/labcontainers/pkg/artifact"
	matrix "github.com/appmana/labcontainers/pkg/kubernetes"
)

// k0sCandidate is a build of the AppMana k0s fork on the stock k0s release
// the stock-declarative lane pins. It replaces only the k0s binaries; the
// release lock, images and Windows manifests stay those of the stock lane.
type k0sCandidate struct {
	Version        string `json:"version"`
	SourceRevision string `json:"sourceRevision"`
	LinuxSHA256    string `json:"linuxSHA256"`
	WindowsSHA256  string `json:"windowsSHA256"`
}

var candidateSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func readK0sCandidate(ctx context.Context, getenv func(string) string) (*k0sCandidate, error) {
	path, digest := getenv("LABCONTAINERS_K0S_CANDIDATE"), getenv("LABCONTAINERS_K0S_CANDIDATE_SHA256")
	if path == "" && digest == "" {
		return nil, nil
	}
	data, err := artifact.ReadFile(ctx, path, digest)
	if err != nil {
		return nil, err
	}
	var c k0sCandidate
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return nil, err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("k0s candidate must be one JSON object")
	}
	return &c, nil
}

func (c *k0sCandidate) apply(tuple *qualificationTuple) error {
	if tuple.Linux.DistributionBinary.Version != stockK0sVersion || tuple.WindowsBinary.Version != stockK0sVersion {
		return fmt.Errorf("a k0s candidate replaces the stock-declarative %s release, not %s", stockK0sVersion, tuple.Linux.DistributionBinary.Version)
	}
	suffix, ok := strings.CutPrefix(c.Version, stockK0sVersion+".appmana.")
	if !ok || !strings.HasPrefix(c.SourceRevision, suffix) {
		return fmt.Errorf("k0s candidate %q must be %s.appmana.<its source revision>", c.Version, stockK0sVersion)
	}
	if !candidateSHA256.MatchString(c.LinuxSHA256) || !candidateSHA256.MatchString(c.WindowsSHA256) {
		return fmt.Errorf("k0s candidate requires lowercase SHA256 digests of both binaries")
	}
	linux, windows := tuple.Linux, tuple.Linux
	linux.DistributionBinary = matrix.ArtifactPin{Version: c.Version, SHA256: c.LinuxSHA256, SourceRevision: c.SourceRevision}
	windows.DistributionBinary = matrix.ArtifactPin{Version: c.Version, SHA256: c.WindowsSHA256, SourceRevision: c.SourceRevision}
	if err := linux.Validate(); err != nil {
		return err
	}
	if err := windows.Validate(); err != nil {
		return fmt.Errorf("Windows distribution artifact: %w", err)
	}
	tuple.Linux.DistributionBinary, tuple.WindowsBinary = linux.DistributionBinary, windows.DistributionBinary
	return nil
}

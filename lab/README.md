# AppMana Calico Labcontainers runner

This runner uses upstream Containerlab Go objects. It has no topology YAML to
maintain and no management network. Windows guest control uses QGA over serial;
the declared Ethernet link is the only simulated network connection.

The runner consumes prebuilt artifacts; it does not download or build Calico.
Use this fork's release branch, not upstream vanilla Calico.

This module pins published Labcontainers commit `43833b0979f7` using Go's
pseudo-version. No local SDK workspace is required: `GOWORK=off go test ./...`
tests the published dependency. Build the matching daemon with
`go install github.com/appmana/labcontainers/cmd/labd@v0.2.0-alpha.2.0.20260922225920-43833b0979f7`
and set `LABCONTAINERS_LABD` to its absolute path.

Run existing project script tests using a preloaded image containing their tools:

```sh
go run . -case script-tests -image YOUR_PRELOADED_IMAGE -artifacts /absolute/evidence/scripts
```

Build the Windows tests from the fork root (outside the integration workspace):

```sh
GOWORK=off GOTOOLCHAIN=go1.26.0 GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go test -c -o /absolute/artifacts/calico-windows.test.exe ./cni-plugin/pkg/dataplane/windows
```

Then, from this runner module with `GOWORK=off`:

```sh
go run . -case windows-tests -image YOUR_PRELOADED_WINDOWS_IMAGE \
  -peer-image YOUR_PRELOADED_PEER_IMAGE \
  -binary /absolute/artifacts/calico-windows.test.exe -binary-sha256 EXPECTED_SHA256 \
  -artifacts /absolute/evidence/windows
```

Both VM and peer images must be selected explicitly; there is no default peer
image. Images use native `image-pull-policy: Never`. Use a repository tag or repository
digest, not a bare Docker image ID (Containerlab interprets it as an image name).
The expected executable SHA-256 is required and checked before launching the
daemon or creating a VM; the verified bytes are the bytes uploaded. Record this
pin when preparing the artifact from the aligned fork. A matching digest proves
content identity, not fork provenance or version alignment. The verified
executable's SHA-256 is printed. Guests are destroyed when the runner
exits; the explicit artifact directory is retained. Windows unit-test success is
not evidence of working Calico pod networking: that requires a separate aligned
Kubernetes/k0s scenario and workload reachability assertions.

## Windows k0s image contract

k0s uses separate node and CNI installer images. Its `install-cni` init container
runs `/opt/cni/bin/install.exe`; the node image's plugin binaries alone do not
satisfy this contract. The `windows/amd64` member of the fork's
`ghcr.io/appmana/cni:<image-tag>` manifest list is that installer image, with
this fork's Calico/IPAM plugins and IPv6 helper binaries, built from
`cni-plugin/Dockerfile-windows`. It does not include the optional Flannel
plugin. Node and CNI images come from the same release tag; the release lock pins their
manifest lists by digest.

kube-controllers is the fork's `kube-controllers` image at the same Calico
version. Linux kube-proxy, pause and CoreDNS are the k0s release's defaults,
and Windows kube-proxy is the fork's HostProcess image, so the qualified set is
the set a k0s cluster pins.

## Isolated k0s networking qualification

`TestLiveK0sWindowsNetwork` is an opt-in product scenario using native
Containerlab, k0s, Pod, and Service objects. Set `LABCONTAINERS_CALICO_MEDIA`
to an absolute path to a prepared read-only ISO, its SHA-256 in
`LABCONTAINERS_CALICO_MEDIA_SHA256`, and explicitly select `LABCONTAINERS_VM_IMAGE`,
`LABCONTAINERS_WINDOWS_IMAGE`, `LABCONTAINERS_LABD`, and `LABCONTAINERS_CONTAINERLAB`.
Run `GOWORK=off go test -v -count=1 -run '^TestLiveK0sWindowsNetwork$' -timeout 45m .`.

The ISO label must be `LCQUAL`, with Joliet filenames for Windows. Include the
verified Linux `k0s` and Windows `k0s.exe` binaries at its root, plus per-platform
image archives named `linux-*.tar` and `windows-*.tar`. OCI archives must retain
the exact configured image-reference annotations, including `:pinned@sha256:...`
where the native k0s image object uses that form. A digest-only import does not
satisfy containerd's exact sandbox image lookup. `crane pull --format oci
--annotate-ref` normalizes combined references to digest-only. After pulling,
run `go run ./cmd/oci-ref LAYOUT 'REPOSITORY:pinned@sha256:DIGEST'` before
archiving the layout. This uses the upstream OCI Index type, verifies the
descriptor digest, and retains both the exact requested runtime name and its
digest-only alias. Containerd's sandbox lookup requires the first while CRI's
normalized lookup also needs the second; either alone failed in live tests.
Inspect the resulting `index.json` rather than assuming a pull option retained
both names.
The exact fork and supporting image references are explicit in the test's
native `ClusterImages` object; each archive is a published image pulled by
that digest (`crane pull --format oci REPOSITORY@sha256:DIGEST`) and annotated
with `cmd/oci-ref`. The workload images are
`docker.io/nicolaka/netshoot@sha256:34eeca87...` (`linux-workload.tar`) and
`mcr.microsoft.com/windows/servercore@sha256:e10503b9...`
(`windows-workload.tar`), annotated with their digest-only names.
No downloads are attempted by the test or enabled in the guests.

The scenario invokes `ipv6-health-check.sh --existing` against native Go-created
pods and services: all-pairs HTTP over PodIP and ClusterIP, plus UDP cluster DNS,
before and after cutting the sole data link. WAN and host-inbound probes are
explicitly disabled. During the outage, serial-controlled local runtime exec
checks both directions and verifies local positive controls. Transport errors
do not count as evidence of a network outage. Windows layer preparation has a
separate deadline from workload readiness and bounded HTTP probes.

This is an IPv4 scenario, not the complete dual-stack or storage matrix.
An opted-out test is a skip, not qualification evidence. Investigation history
and run results belong in commit messages.

### Windows ACL churn and HNS ACL rewrites

`TestLiveWindowsACLChurn` (`LABCONTAINERS_WINDOWS_ACL_CHURN=1`) holds established connections from `hc-windows` while pods in a policy-selected namespace start and stop, and fails if any round trip breaks. Afterwards it requires that the churn left no orphan IPAM allocation (neither a handle nor `releasedAt`) and that every address left in cooldown is reclaimed, by the next assignment on its block or by kube-controllers' cold-IP GC, within `ipCooldownSeconds` plus the kube-controllers IPAM sync period.

`TestLiveWindowsACLRewriteComparison` (`LABCONTAINERS_WINDOWS_ACL_REWRITE=1`) measures how each way of rewriting one endpoint's HNS ACLs disturbs an established flow. Build the harness with `GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOWORK=off go build -o hns-acl-rewrite.exe ./cmd/hns-acl-rewrite` and set `LABCONTAINERS_WINDOWS_ACL_REWRITE_BINARY` and `LABCONTAINERS_WINDOWS_ACL_REWRITE_SHA256`. A policy allows `hc-windows` to reach one peer on TCP 9002 by address; every rewrite adds `hc-linux` to that rule or removes it again. Each method (`v1-changed`, `v2-update`, `v2-add-remove`, `v2-additions-only`; override with `LABCONTAINERS_WINDOWS_ACL_REWRITE_METHODS`) runs 400 rewrites 3 s apart (`LABCONTAINERS_WINDOWS_ACL_REWRITE_COUNT`) under a persistent echo probe that separates late replies, lost flows and broken connections. For the Add/Remove methods the report gives, per removal, which peer stayed allowed and for how long both rule sets were installed. Four overlap holds then keep both sets installed for 15 s, with the new set ahead of and behind the old one, and count new connections to the peer in each phase.

```sh
LABCONTAINERS_WINDOWS_ACL_REWRITE=1 GOWORK=off go test -v -count=1 -run '^TestLiveWindowsACLRewriteComparison$' -timeout=150m .
```

### Windows destination Service egress

With the pinned mixed-OS VyOS fixture inputs configured, run the focused gate from this directory:

```sh
LABCONTAINERS_WINDOWS_SERVICE_EGRESS=1 GOWORK=off go test -v -count=1 -run '^TestLiveWindowsServiceEgress$' -timeout=90m .
```

The test runs the health matrix, applies an egress policy to the Windows probe and checks when the Linux-backed Service becomes reachable. It exercises translated TCP ports, UDP binding and the last UDP port in a 512-port relay range. To qualify a native candidate against the same offline images, set `LABCONTAINERS_WINDOWS_SERVICE_EGRESS_BINARY` to the cross-built `cmd/calico-windows` executable and `LABCONTAINERS_WINDOWS_SERVICE_EGRESS_SHA256` to its SHA-256. The harness verifies the binary inside the guest and waits for the candidate Felix process before probing. With those two variables unset it uses the Felix binary in the pinned image.

package main

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf16"
)

// A run started with LABCONTAINERS_WINDOWS_SNAPSHOTTER=cimfs carries cimfs to
// every image import, readiness check and runtime configuration; the default
// stays windows.
func TestWindowsSnapshotterReachesEverySite(t *testing.T) {
	base := []byte("version = 3\n\n[[plugins.'io.containerd.transfer.v1.local'.unpack_config]]\n  platform = 'windows/amd64'\n  snapshotter = 'windows'\n  differ = 'windows'\n")
	for _, s := range []windowsSnapshotter{"windows", "cimfs"} {
		want := string(s)
		if got := qualificationRuntimeImages(s); got.Snapshotter != want {
			t.Errorf("%s: qualification images use %q", s, got.Snapshotter)
		}
		in := upgradeInputs{Snapshotter: s}
		if got := in.windowsImages(`C:\stage\bin\ctr.exe`, false); got.Snapshotter != want || !got.LocalImport {
			t.Errorf("%s: upgrade unpacking import %+v", s, got)
		}
		if got := in.windowsImages(`C:\stage\bin\ctr.exe`, true); got.Snapshotter != want || got.LocalImport {
			t.Errorf("%s: upgrade content-only import %+v", s, got)
		}
		config := string(in.windowsConfig(base))
		if !strings.Contains(config, "snapshotter = '"+want+"'\n  differ = '"+want+"'") {
			t.Errorf("%s: upgrade transfer unpack config\n%s", s, config)
		}
		if s == "cimfs" && !strings.Contains(config, "[plugins.'io.containerd.cri.v1.images']\n  snapshotter = 'cimfs'") {
			t.Errorf("cimfs: upgrade CRI image snapshotter\n%s", config)
		}
		if s == "cimfs" && !strings.Contains(config, "[plugins.'io.containerd.service.v1.diff-service']\n  default = ['windows', 'windows-lcow', 'cimfs']") {
			t.Errorf("cimfs: the CRI unpack differs do not include cimfs\n%s", config)
		}
		if got := retainedRuntimeImages(`C:\stage`, s); got.Snapshotter != want {
			t.Errorf("%s: retained baseline images use %q", s, got.Snapshotter)
		}
		sum := sha256.Sum256(s.runtimeConfig(base))
		if got := s.configSHA256(base); got != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: retained baseline expects config %s", s, got)
		}
		for _, mode := range []string{"", "kubernetes"} {
			_, argv, err := retainedWindowsPrepareCommand(mode, s)
			if err != nil {
				t.Fatal(err)
			}
			script := argv[len(argv)-1]
			if mode == "kubernetes" {
				script = decodeEncodedCommand(t, script)
			}
			if !strings.Contains(script, "--snapshotter "+want+" ") {
				t.Errorf("%s/%q: retained prepare imports with %s", s, mode, script)
			}
		}
	}
}

func TestUpgradeInputsRejectAnUnknownWindowsSnapshotter(t *testing.T) {
	env := map[string]string{"LABCONTAINERS_WINDOWS_SNAPSHOTTER": "blockcim"}
	_, err := readUpgradeInputs(context.Background(), func(key string) string { return env[key] })
	if err == nil || !strings.Contains(err.Error(), "blockcim") {
		t.Fatalf("accepted or misreported: %v", err)
	}
}

func decodeEncodedCommand(t *testing.T, encoded string) string {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(data)%2 != 0 {
		t.Fatalf("encoded command: %v", err)
	}
	units := make([]uint16, len(data)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(data[i*2:])
	}
	return string(utf16.Decode(units))
}

func TestCimfsConfigExtendsAnExistingDiffServiceList(t *testing.T) {
	base := "version = 3\n\n[plugins.'io.containerd.service.v1.diff-service']\n  default = ['windows', 'windows-lcow']\n"
	got := string(windowsSnapshotter("cimfs").runtimeConfig([]byte(base)))
	if strings.Count(got, "diff-service") != 1 || !strings.Contains(got, "default = ['windows', 'windows-lcow', 'cimfs']") {
		t.Fatalf("%s", got)
	}
}

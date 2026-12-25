package main

import (
	"errors"
	"strings"
	"testing"
)

func TestRefsBootStartAlreadyLoadedAtBootDoesNotReboot(t *testing.T) {
	err := prepareRefsBootStart(func(string) (string, error) { return "ready\r\n", nil }, func() error {
		t.Fatal("unexpected reboot")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRefsBootStartRebootsOnceThenRequiresReady(t *testing.T) {
	var calls []string
	results := []string{"reboot", "ready"}
	err := prepareRefsBootStart(func(script string) (string, error) {
		if !strings.Contains(script, `HKLM:\SYSTEM\CurrentControlSet\Services\ReFS`) || !strings.Contains(script, "-Value 1") {
			t.Fatalf("script does not set ReFS Start=1: %s", script)
		}
		calls = append(calls, "run")
		r := results[0]
		results = results[1:]
		return r, nil
	}, func() error { calls = append(calls, "reboot"); return nil })
	if err != nil || strings.Join(calls, ",") != "run,reboot,run" {
		t.Fatalf("%v %v", calls, err)
	}
}

func TestRefsBootStartFailsWhenStillNotLoadedAfterReboot(t *testing.T) {
	err := prepareRefsBootStart(func(string) (string, error) { return "reboot", nil }, func() error { return nil })
	if err == nil {
		t.Fatal("accepted ReFS that is not loaded at boot after one reboot")
	}
}

func TestRefsBootStartPropagatesErrors(t *testing.T) {
	boom := errors.New("boom")
	if err := prepareRefsBootStart(func(string) (string, error) { return "", boom }, func() error { return nil }); !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
	if err := prepareRefsBootStart(func(string) (string, error) { return "reboot", nil }, func() error { return boom }); !errors.Is(err, boom) {
		t.Fatalf("%v", err)
	}
	if err := prepareRefsBootStart(func(string) (string, error) { return "maybe", nil }, func() error { return nil }); err == nil {
		t.Fatal("accepted unexpected state")
	}
}

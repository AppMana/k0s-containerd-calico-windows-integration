package main

import (
	"fmt"
	"strings"
)

// refsBootStartScript mirrors the Windows worker playbook: ReFS starts at
// boot (Start=1) so it registers before CimFS. A demand-started ReFS heads
// the disk file system queue, answers CIM disks with
// STATUS_INVALID_DEVICE_REQUEST, and IopMountVolume stops there, so CIM
// mounts fail until the next boot. It reports reboot until ReFS is both set
// to boot start and running.
const refsBootStartScript = `$ErrorActionPreference='Stop'
$k='HKLM:\SYSTEM\CurrentControlSet\Services\ReFS'
if((Get-ItemProperty $k).Start -ne 1){ Set-ItemProperty $k -Name Start -Value 1 -Type DWord; 'reboot'; exit 0 }
if((Get-Service refs).Status -eq 'Running'){ 'ready' } else { 'reboot' }`

// prepareRefsBootStart allows exactly one reboot; ReFS still not loaded after
// it fails the lab instead of retrying.
func prepareRefsBootStart(run func(string) (string, error), reboot func() error) error {
	for attempt := 0; attempt < 2; attempt++ {
		state, err := run(refsBootStartScript)
		if err != nil {
			return err
		}
		switch strings.TrimSpace(state) {
		case "ready":
			return nil
		case "reboot":
			if attempt == 1 {
				return fmt.Errorf("ReFS is not loaded at boot after one reboot")
			}
			if err := reboot(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("unexpected ReFS boot start state %q", state)
		}
	}
	return fmt.Errorf("ReFS boot start incomplete")
}

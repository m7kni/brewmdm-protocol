package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

var checkedAt = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

func image(t *testing.T, changes map[string]string) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		".dockerenv":                             "",
		"etc/os-release":                         "# comment\nID=debian\nVERSION_ID=\"13\"\n",
		"proc/sys/kernel/osrelease":              "6.12.57+deb13-arm64\n",
		"proc/cpuinfo":                           "processor\t: 0\nmodel name\t: Example CPU\n",
		"proc/meminfo":                           "MemTotal:        8388608 kB\n",
		"proc/uptime":                            "3600.25 7000.00\n",
		"proc/stat":                              "cpu 1 2 3\nbtime 1796036400\n",
		"sys/class/dmi/id/product_name":          "Example Virtual Machine\n",
		"sys/kernel/security/lsm":                "lockdown,capability,selinux",
		"sys/fs/selinux/enforce":                 "1",
		"sys/kernel/security/lockdown":           "none [integrity] confidentiality",
		"sys/module/apparmor/parameters/enabled": "Y",
	}
	for path, content := range changes {
		files[path] = content
	}
	for path, content := range files {
		if content == "-" {
			continue
		}
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestCheckAcceptsAnImageAndKeepsEverySecurityMemberUnknown(t *testing.T) {
	var out bytes.Buffer
	root := image(t, nil)
	if err := check(root, "debian", "arm64", "arm64", checkedAt, &out); err != nil {
		t.Fatal(err)
	}
	facts, err := collect(root, "arm64", checkedAt)
	if err != nil {
		t.Fatal(err)
	}
	// The fixture has readable host security sources. Inside a container they say nothing.
	if facts.Security != (protocol.LinuxSecurityV1{
		UefiSecureBoot: "unknown", KernelLockdown: "unknown", Selinux: "unknown",
		AppArmor: "unknown", RootVolumeEncryption: "unknown",
	}) {
		t.Fatalf("security = %+v", facts.Security)
	}
	if *facts.OperatingSystem.Version != "13" || *facts.Hardware.PhysicalMemoryBytes != 8589934592 ||
		*facts.Runtime.UptimeSeconds != 3600 || *facts.Runtime.LastBootAt != "2026-11-30T11:00:00Z" ||
		*facts.Hardware.Chip != "Example CPU" || *facts.Hardware.ModelIdentifier != "Example Virtual Machine" {
		t.Fatalf("record = %+v", facts)
	}
	for _, want := range []string{
		"selinux /sys/fs/selinux/enforce openable",
		"rootVolumeEncryption /proc/self/mountinfo missing",
		"device facts v3 accepted; all security states unknown",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q", want)
		}
	}
	for _, forbidden := range []string{"Example CPU", "Example Virtual Machine", "6.12.57+deb13-arm64", "2026-11-30T11:00:00Z", "hashRevision"} {
		if strings.Contains(out.String(), forbidden) {
			t.Errorf("output exposes %q", forbidden)
		}
	}
}

func TestCheckRefuses(t *testing.T) {
	for name, test := range map[string]struct {
		changes                                    map[string]string
		distribution, architecture, goArchitecture string
	}{
		"a host":                   {map[string]string{".dockerenv": "-"}, "debian", "arm64", "arm64"},
		"another distribution":     {nil, "almalinux", "arm64", "arm64"},
		"another architecture":     {nil, "debian", "x86_64", "arm64"},
		"an unknown architecture":  {nil, "debian", "riscv64", "riscv64"},
		"no kernel release":        {map[string]string{"proc/sys/kernel/osrelease": "-"}, "debian", "arm64", "arm64"},
		"an over-long release":     {map[string]string{"proc/sys/kernel/osrelease": strings.Repeat("k", int(protocol.DeviceFactsV3KernelReleaseUtf8Bytes)+1)}, "debian", "arm64", "arm64"},
		"a distribution not named": {map[string]string{"etc/os-release": "ID=\"Not Valid\"\n"}, "Not Valid", "arm64", "arm64"},
	} {
		if check(image(t, test.changes), test.distribution, test.architecture, test.goArchitecture, checkedAt, &bytes.Buffer{}) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestCollectTurnsUnusableSourcesIntoNull(t *testing.T) {
	root := image(t, map[string]string{
		"etc/os-release":                "ID=" + strings.Repeat("a", int(protocol.DeviceFactsV3DistributionIdUtf8Bytes)+1) + "\nVERSION_ID=" + strings.Repeat("1", int(protocol.DeviceFactsV1OsVersionUtf8Bytes)+1) + "\n",
		"proc/cpuinfo":                  "processor\t: 0\n",
		"proc/meminfo":                  "MemTotal: unreadable\n",
		"proc/uptime":                   "unreadable\n",
		"proc/stat":                     "btime 4102444800\n",
		"sys/class/dmi/id/product_name": "\xff",
	})
	facts, err := collect(root, "amd64", checkedAt)
	if err != nil {
		t.Fatal(err)
	}
	if facts.OperatingSystem.DistributionID != nil || facts.OperatingSystem.Version != nil || facts.Hardware.ModelIdentifier != nil ||
		facts.Hardware.Chip != nil || facts.Hardware.PhysicalMemoryBytes != nil || facts.Runtime.UptimeSeconds != nil || facts.Runtime.LastBootAt != nil {
		t.Fatalf("facts = %+v", facts)
	}
	if facts.Hardware.Architecture != "x86_64" {
		t.Fatalf("architecture = %s", facts.Hardware.Architecture)
	}
}

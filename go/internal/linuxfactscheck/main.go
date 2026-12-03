// Command linuxfactscheck checks, inside one Linux image, that a non-root process can build a device
// facts v3 record the strict decoder accepts. It is a qualification check and not a collector: it has
// no positive rule for any security member, so every one is an explicit unknown.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// securitySources are the files the Linux security members are read from on a host. The check only
// reports whether this process can open each one.
var securitySources = []struct {
	member string
	path   string
}{
	{"uefiSecureBoot", "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"},
	{"kernelLockdown", "sys/kernel/security/lockdown"},
	{"kernelLockdown", "sys/kernel/security/lsm"},
	{"selinux", "sys/kernel/security/lsm"},
	{"selinux", "sys/fs/selinux/enforce"},
	{"appArmor", "sys/kernel/security/lsm"},
	{"appArmor", "sys/module/apparmor/parameters/enabled"},
	{"rootVolumeEncryption", "proc/self/mountinfo"},
	{"rootVolumeEncryption", "sys/dev/block"},
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: linuxfactscheck <distribution-id> <arm64|x86_64>")
		os.Exit(2)
	}
	if os.Getuid() == 0 {
		fmt.Fprintln(os.Stderr, "linuxfactscheck: run as a non-root user")
		os.Exit(2)
	}
	if err := check("/", os.Args[1], os.Args[2], runtime.GOARCH, time.Now(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "linuxfactscheck:", err)
		os.Exit(1)
	}
}

// check verifies the record without logging its contents.
func check(root, distribution, architecture, goArchitecture string, now time.Time, out io.Writer) error {
	if !insideContainer(root) {
		return errors.New("not inside a container; host values belong to the Linux agent's collector")
	}
	for _, source := range securitySources {
		if _, err := fmt.Fprintf(out, "%s /%s %s\n", source.member, source.path, sourceState(filepath.Join(root, source.path))); err != nil {
			return err
		}
	}
	facts, err := collect(root, goArchitecture, now)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(protocol.DeviceFactsV3{Linux: &facts})
	if err != nil {
		return errors.New("the record does not encode")
	}
	decoded, err := protocol.DecodeDeviceFactsV3(raw)
	if err != nil || decoded.Linux == nil {
		return errors.New("the strict decoder refused the record")
	}
	if id := decoded.Linux.OperatingSystem.DistributionID; id == nil || *id != distribution {
		return errors.New("the distribution does not match the expected image")
	}
	if decoded.Linux.Hardware.Architecture != architecture {
		return errors.New("the architecture does not match the expected image")
	}
	if decoded.Linux.Security != unknownSecurity() {
		return errors.New("a security member is not unknown inside a container")
	}
	_, err = fmt.Fprintln(out, "device facts v3 accepted; all security states unknown")
	return err
}

func unknownSecurity() protocol.LinuxSecurityV1 {
	return protocol.LinuxSecurityV1{
		UefiSecureBoot:       protocol.LinuxUefiSecureBootStateV1Unknown,
		KernelLockdown:       protocol.LinuxKernelLockdownStateV1Unknown,
		Selinux:              protocol.LinuxSelinuxStateV1Unknown,
		AppArmor:             protocol.LinuxAppArmorStateV1Unknown,
		RootVolumeEncryption: protocol.LinuxRootVolumeEncryptionStateV1Unknown,
	}
}

func insideContainer(root string) bool {
	for _, marker := range []string{".dockerenv", "run/.containerenv", "run/systemd/container"} {
		if _, err := os.Stat(filepath.Join(root, marker)); err == nil {
			return true
		}
	}
	return false
}

func sourceState(path string) string {
	file, err := os.Open(path)
	switch {
	case err == nil:
		_ = file.Close()
		return "openable"
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	case errors.Is(err, fs.ErrPermission):
		return "denied"
	default:
		return "unreadable"
	}
}

// collect reads the common members. A missing, malformed or over-bound source becomes null, except
// the kernel release and the architecture, without which there is no report.
func collect(root, goArchitecture string, now time.Time) (protocol.LinuxDeviceFactsV3, error) {
	architecture, ok := map[string]string{"amd64": "x86_64", "arm64": "arm64"}[goArchitecture]
	if !ok {
		return protocol.LinuxDeviceFactsV3{}, fmt.Errorf("no report on architecture %s", goArchitecture)
	}
	release := bounded(readText(root, "proc/sys/kernel/osrelease"), protocol.DeviceFactsV3KernelReleaseUtf8Bytes)
	if release == nil {
		return protocol.LinuxDeviceFactsV3{}, errors.New("no report without a kernel release")
	}
	osRelease := parseOSRelease(readText(root, "etc/os-release"))
	if len(osRelease) == 0 {
		osRelease = parseOSRelease(readText(root, "usr/lib/os-release"))
	}
	now = now.UTC().Truncate(time.Second)
	return protocol.LinuxDeviceFactsV3{
		HashRevision: "brewmdm.device-facts/v3",
		Platform:     protocol.DeviceFactsPlatformV3Linux,
		CollectedAt:  now.Format(time.RFC3339),
		OperatingSystem: protocol.LinuxOperatingSystemV1{
			Name:           "Linux",
			DistributionID: distributionID(osRelease["ID"]),
			Version:        bounded(osRelease["VERSION_ID"], protocol.DeviceFactsV1OsVersionUtf8Bytes),
			KernelRelease:  *release,
		},
		Hardware: protocol.DeviceHardwareV1{
			ModelIdentifier:     bounded(readText(root, "sys/class/dmi/id/product_name"), protocol.DeviceFactsV1ModelIdentifierUtf8Bytes),
			Architecture:        architecture,
			Chip:                bounded(lineValue(readText(root, "proc/cpuinfo"), "model name"), protocol.DeviceFactsV1ChipUtf8Bytes),
			PhysicalMemoryBytes: physicalMemory(root),
		},
		Runtime:  protocol.DeviceRuntimeV1{UptimeSeconds: uptime(root), LastBootAt: lastBoot(root, now)},
		Security: unknownSecurity(),
	}, nil
}

func readText(root, path string) string {
	raw, err := os.ReadFile(filepath.Join(root, path))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

func bounded(value string, maximum uint64) *string {
	if value == "" || uint64(len(value)) > maximum || !utf8.ValidString(value) {
		return nil
	}
	return &value
}

func distributionID(value string) *string {
	for _, r := range value {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '.' && r != '_' && r != '-' {
			return nil
		}
	}
	return bounded(value, protocol.DeviceFactsV3DistributionIdUtf8Bytes)
}

func parseOSRelease(text string) map[string]string {
	values := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found || strings.HasPrefix(key, "#") {
			continue
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		values[key] = value
	}
	return values
}

func lineValue(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		if key, value, found := strings.Cut(line, ":"); found && strings.TrimSpace(key) == name {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func physicalMemory(root string) *uint64 {
	fields := strings.Fields(lineValue(readText(root, "proc/meminfo"), "MemTotal"))
	if len(fields) != 2 || fields[1] != "kB" {
		return nil
	}
	kibibytes, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil || kibibytes > protocol.DeviceFactsV1MaximumByteQuantity/1024 {
		return nil
	}
	total := kibibytes * 1024
	return &total
}

func uptime(root string) *uint64 {
	whole, _, _ := strings.Cut(readText(root, "proc/uptime"), ".")
	seconds, err := strconv.ParseUint(whole, 10, 64)
	if err != nil || seconds > protocol.DeviceFactsV1MaximumUptimeSeconds {
		return nil
	}
	return &seconds
}

func lastBoot(root string, now time.Time) *string {
	for _, line := range strings.Split(readText(root, "proc/stat"), "\n") {
		text, found := strings.CutPrefix(line, "btime ")
		if !found {
			continue
		}
		seconds, err := strconv.ParseInt(text, 10, 64)
		if err != nil || seconds <= 0 || seconds > now.Unix() {
			return nil
		}
		boot := time.Unix(seconds, 0).UTC().Format(time.RFC3339)
		return &boot
	}
	return nil
}

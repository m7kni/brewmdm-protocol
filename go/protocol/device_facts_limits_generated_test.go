package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The receiver-side future-skew bound is not applied by any decoder, so the only
// proof that the Go consumers see the frozen value is this comparison against the
// authoritative limits file.
func TestDeviceFactsV1MaximumFutureSkewMatchesAuthoritativeSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-facts-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]uint64
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	want, ok := source["maximumFutureSkewSeconds"]
	if !ok {
		t.Fatal("device-facts-limits.v1.json has no maximumFutureSkewSeconds")
	}
	if DeviceFactsV1MaximumFutureSkewSeconds != want {
		t.Fatalf("DeviceFactsV1MaximumFutureSkewSeconds = %d, want %d", DeviceFactsV1MaximumFutureSkewSeconds, want)
	}
}

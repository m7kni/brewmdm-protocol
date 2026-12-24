package agentdiagnostics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const issuedAt uint64 = 1786365086

func liveConfiguration() ConfigurationV1 {
	return ConfigurationV1{
		SchemaID:        ConfigurationSchemaIDV1,
		ProtocolVersion: ConfigurationProtocolVersionV1,
		Levels: LevelsV1{
			Daemon:      LevelV1Debug,
			Containment: LevelV1Info,
			RootHelper:  LevelV1Error,
		},
		IssuedAt:  issuedAt,
		ExpiresAt: issuedAt + AgentDiagnosticsV1MaximumRaisedLevelSeconds,
	}
}

func TestIssuedAtDistinguishesZeroFromNull(t *testing.T) {
	raw := `{"schemaId":"` + ConfigurationSchemaIDV1 + `","protocolVersion":1,` +
		`"levels":{"daemon":"info","containment":"info","rootHelper":"info"},` +
		`"issuedAt":0,"expiresAt":60}`
	if _, err := DecodeConfigurationV1([]byte(raw)); err != nil {
		t.Fatalf("issuedAt 0: %v", err)
	}
	if _, err := DecodeConfigurationV1([]byte(strings.Replace(raw, `"issuedAt":0`, `"issuedAt":null`, 1))); err == nil {
		t.Fatal("accepted null issuedAt")
	}
}

func TestRoundTripsALiveConfiguration(t *testing.T) {
	expected := liveConfiguration()
	raw, err := EncodeConfigurationV1(expected)
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeConfigurationV1(raw)
	if err != nil || value != expected {
		t.Fatalf("configuration=%#v err=%v", value, err)
	}
}

// TestVocabularyIsExactlyBrewMDMEndpointLogLevel guards the deviation recorded
// in docs/protocol-batch-2026-08-10.md: macos-agent#42 asks for error/warn/info/
// debug, but BrewMDMEndpointLogLevel has three levels and a `warn` on the wire
// would be a value no record can ever be emitted at.
func TestVocabularyIsExactlyBrewMDMEndpointLogLevel(t *testing.T) {
	levels := LevelsOrderedV1()
	if len(levels) != 3 || levels[0] != LevelV1Error || levels[1] != LevelV1Info || levels[2] != LevelV1Debug {
		t.Fatalf("levels=%#v", levels)
	}
	if DefaultLevelV1 != LevelV1Info {
		t.Fatalf("default=%s", DefaultLevelV1)
	}
	if ValidLevelV1("warn") {
		t.Fatal("warn accepted")
	}
	raw := `{"schemaId":"` + ConfigurationSchemaIDV1 + `","protocolVersion":1,` +
		`"levels":{"daemon":"warn","containment":"info","rootHelper":"info"},` +
		`"issuedAt":1786365086,"expiresAt":1786365146}`
	if _, err := DecodeConfigurationV1([]byte(raw)); err == nil {
		t.Fatal("warn level was accepted")
	}
}

// TestAlwaysExpiresAndNeverBeyondTheCeiling is the reason the endpoint, not the
// control plane, is authoritative on expiry: a control plane that goes away must
// never be able to leave a Mac at debug.
func TestAlwaysExpiresAndNeverBeyondTheCeiling(t *testing.T) {
	beyond := liveConfiguration()
	beyond.ExpiresAt = beyond.IssuedAt + AgentDiagnosticsV1MaximumRaisedLevelSeconds + 1
	if _, err := EncodeConfigurationV1(beyond); err == nil {
		t.Fatal("a configuration beyond the ceiling was encoded")
	}
	if validConfiguration(beyond) {
		t.Fatal("a configuration beyond the ceiling was valid")
	}

	instant := liveConfiguration()
	instant.ExpiresAt = instant.IssuedAt
	if validConfiguration(instant) {
		t.Fatal("a configuration that never lives was valid")
	}

	value := liveConfiguration()
	if ExpiredV1(value, value.ExpiresAt-1) {
		t.Fatal("a live configuration reported expired")
	}
	if !ExpiredV1(value, value.ExpiresAt) {
		t.Fatal("a lapsed configuration reported live")
	}
}

func TestRefusesAnythingTheClosedShapeDoesNotName(t *testing.T) {
	prefix := `{"schemaId":"` + ConfigurationSchemaIDV1 + `","protocolVersion":1,`
	levels := `"levels":{"daemon":"info","containment":"info","rootHelper":"info"},`
	tail := `"issuedAt":1786365086,"expiresAt":1786365146}`
	for _, raw := range []string{
		// An administrator contact on an unsigned document would be a phishing
		// surface; it belongs in signed policy or nowhere. See macos-agent#22.
		prefix + levels + `"issuedAt":1786365086,"expiresAt":1786365146,"administratorContact":"it@example.test"}`,
		`{"schemaId":"urn:brewmdm:protocol:other:v1","protocolVersion":1,` + levels + tail,
		`{"schemaId":"` + ConfigurationSchemaIDV1 + `","protocolVersion":2,` + levels + tail,
		prefix + `"levels":{"daemon":"info","containment":"info"},` + tail,
		prefix + levels + `"issuedAt":1786365086}`,
		prefix + levels + `"issuedAt":1786365086,"issuedAt":1786365086,"expiresAt":1786365146}`,
		prefix + levels + `"issuedAt":1.786365086e9,"expiresAt":1786365146}`,
		"not json",
		"{" + strings.Repeat(" ", int(AgentDiagnosticsV1OuterIngressBytes)) + "}",
	} {
		if _, err := DecodeConfigurationV1([]byte(raw)); err == nil {
			t.Fatalf("invalid configuration was accepted: %s", raw)
		}
	}
}

func TestWave19DiagnosticsVocabularyBoundAndClosedShape(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "agent-diagnostics-level-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeConfigurationV1(valid); err != nil {
		t.Fatalf("valid vector: %v", err)
	}
	if got := uint64(len(LevelsOrderedV1())); got != AgentDiagnosticsV1MaximumDiagnosticsLevelVocabularyEntries {
		t.Fatalf("level vocabulary entries=%d bound=%d", got, AgentDiagnosticsV1MaximumDiagnosticsLevelVocabularyEntries)
	}
	raw := `{"schemaId":"` + ConfigurationSchemaIDV1 + `","protocolVersion":1,` +
		`"levels":{"daemon":"debug","containment":"info","rootHelper":"error","content":"richer"},` +
		`"issuedAt":1786365086,"expiresAt":1786365146}`
	if _, err := DecodeConfigurationV1([]byte(raw)); err == nil {
		t.Fatal("diagnostics configuration accepted richer record content")
	}
}

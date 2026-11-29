package protocol

// Regression record for the effective-policy canonical string quoting repair
// (issue #67). quoteJSON in effective_policy.go used to be strconv.Quote, which
// writes Go escapes rather than JSON escapes. It now writes RFC 8785 (JCS)
// strings: the five short escapes, lowercase backslash-u00xx for the other C0
// controls, and every other scalar as literal UTF-8. The v2 and v3 canonical
// payloads render upgradeSafety targetVersion through it; targetVersion is the
// only free-text string in either payload (every other string is held to an
// ASCII pattern by the schema), so it is the field these cases vary.
//
// Schema-valid targetVersion text is any string of 1 to 8192 UTF-8 bytes, so
// every input below is accepted by DecodeEffectivePolicyPayloadV2 and the v3
// validator.
//
// Each case keeps legacyGo, the fragment strconv.Quote emitted before the
// repair, as the change record. The inputs where it differed from RFC 8785 are
// U+0000 to U+001F other than the five short escapes, U+000B, U+007F, U+0085,
// U+00A0, U+00AD, U+FEFF, U+2028, U+2029, U+E000 and U+E0001. For U+0000,
// U+0001, U+001F, U+000B, U+007F and U+E0001 the legacy output was not valid
// JSON at all.
//
// Meaning for signed preimages. The canonical payload bytes are hashed
// (canonicalPayloadSha256) and the digest is framed into the signed bytes, so a
// byte difference is a different preimage. The Swift writer
// (canonicalJSONString in EffectivePolicyProtocol.swift) and the TypeScript
// writer (JSON.stringify in effective-policy.ts) already emitted the RFC 8785
// form; after the repair Go agrees with both, which the shared vector
// canonicalQuoting in vectors/valid/effective-policy-v2.json proves for all
// three languages. A bundle whose digest covers the legacy Go bytes for a
// differing input is now refused; one whose digest covers the RFC 8785 bytes is
// accepted.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// jcsString encodes value as an RFC 8785 JSON string. It re-marshals with
// encoding/json (HTML escaping off) and then undoes the one divergence from
// RFC 8785 that encoding/json keeps: it always escapes U+2028 and U+2029,
// while RFC 8785 writes them literally. The scan is token-aware so a literal
// backslash followed by "u2028" in the input is never touched.
func jcsString(t *testing.T, value string) string {
	t.Helper()
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatal(err)
	}
	marshalled := strings.TrimSuffix(buffer.String(), "\n")
	var out strings.Builder
	for index := 0; index < len(marshalled); index++ {
		if marshalled[index] == '\\' && index+1 < len(marshalled) {
			if marshalled[index+1] == 'u' && index+6 <= len(marshalled) {
				switch strings.ToLower(marshalled[index : index+6]) {
				case "\\u2028":
					out.WriteString("\u2028")
					index += 5
					continue
				case "\\u2029":
					out.WriteString("\u2029")
					index += 5
					continue
				}
			}
			out.WriteByte(marshalled[index])
			out.WriteByte(marshalled[index+1])
			index++
			continue
		}
		out.WriteByte(marshalled[index])
	}
	return out.String()
}

type quotingCase struct {
	name        string
	target      string
	legacyGo    string // what strconv.Quote emitted before the repair
	jcs         string // RFC 8785 string, written out by hand
	differs     bool
	legacyValid bool // whether the legacy fragment is itself valid JSON
}

func quotingCases() []quotingCase {
	return []quotingCase{
		{name: "control_u0001", target: "1.0\x01beta", legacyGo: `"1.0\x01beta"`, jcs: `"1.0\u0001beta"`, differs: true},
		{name: "control_u001f", target: "1.0\x1fbeta", legacyGo: `"1.0\x1fbeta"`, jcs: `"1.0\u001fbeta"`, differs: true},
		{name: "control_u0000", target: "1.0\x00beta", legacyGo: `"1.0\x00beta"`, jcs: `"1.0\u0000beta"`, differs: true},
		{name: "vertical_tab_u000b", target: "1.0\vbeta", legacyGo: `"1.0\vbeta"`, jcs: `"1.0\u000bbeta"`, differs: true},
		{name: "delete_u007f", target: "1.0\x7fbeta", legacyGo: `"1.0\x7fbeta"`, jcs: "\"1.0\x7fbeta\"", differs: true},
		{name: "next_line_u0085", target: "1.0\u0085beta", legacyGo: `"1.0\u0085beta"`, jcs: "\"1.0\u0085beta\"", differs: true, legacyValid: true},
		{name: "line_separator_u2028", target: "1.0\u2028beta", legacyGo: `"1.0\u2028beta"`, jcs: "\"1.0\u2028beta\"", differs: true, legacyValid: true},
		{name: "paragraph_separator_u2029", target: "1.0\u2029beta", legacyGo: `"1.0\u2029beta"`, jcs: "\"1.0\u2029beta\"", differs: true, legacyValid: true},
		{name: "no_break_space_u00a0", target: "1.0\u00a0beta", legacyGo: `"1.0\u00a0beta"`, jcs: "\"1.0\u00a0beta\"", differs: true, legacyValid: true},
		{name: "soft_hyphen_u00ad", target: "1.0\u00adbeta", legacyGo: `"1.0\u00adbeta"`, jcs: "\"1.0\u00adbeta\"", differs: true, legacyValid: true},
		{name: "byte_order_mark_ufeff", target: "1.0\ufeffbeta", legacyGo: `"1.0\ufeffbeta"`, jcs: "\"1.0\ufeffbeta\"", differs: true, legacyValid: true},
		{name: "private_use_ue000", target: "1.0\ue000beta", legacyGo: `"1.0\ue000beta"`, jcs: "\"1.0\ue000beta\"", differs: true, legacyValid: true},
		{name: "language_tag_u_e0001", target: "1.0\U000e0001beta", legacyGo: `"1.0\U000e0001beta"`, jcs: "\"1.0\U000e0001beta\"", differs: true},
		{name: "html_sensitive", target: "1.0<b>&rc'", legacyGo: `"1.0<b>&rc'"`, jcs: `"1.0<b>&rc'"`, legacyValid: true},
		{name: "escaped_literal", target: "2.0\"beta\"\\candidate\n\t\r\b\f1", legacyGo: `"2.0\"beta\"\\candidate\n\t\r\b\f1"`, jcs: `"2.0\"beta\"\\candidate\n\t\r\b\f1"`, legacyValid: true},
		{name: "literal_backslash_u2028", target: `1.0\u2028beta`, legacyGo: `"1.0\\u2028beta"`, jcs: `"1.0\\u2028beta"`, legacyValid: true},
		{name: "printable_non_ascii", target: "1.0-é日本語😀", legacyGo: "\"1.0-é日本語😀\"", jcs: "\"1.0-é日本語😀\"", legacyValid: true},
	}
}

func TestEffectivePolicyQuotingJCSShimMatchesHandWrittenFragments(t *testing.T) {
	t.Parallel()
	for _, c := range quotingCases() {
		t.Run(c.name, func(t *testing.T) {
			if got := jcsString(t, c.target); got != c.jcs {
				t.Fatalf("jcs shim for %q: got %q, hand-written %q", c.target, got, c.jcs)
			}
			if got := strconv.Quote(c.target); got != c.legacyGo {
				t.Fatalf("legacy record for %q: strconv.Quote gives %q, recorded %q", c.target, got, c.legacyGo)
			}
			if c.differs != (c.legacyGo != c.jcs) {
				t.Fatalf("differs=%t disagrees with the legacy and JCS fragments", c.differs)
			}
			if c.legacyValid != json.Valid([]byte(c.legacyGo)) {
				t.Fatalf("legacyValid=%t but json.Valid(%q)=%t", c.legacyValid, c.legacyGo, json.Valid([]byte(c.legacyGo)))
			}
			if !json.Valid([]byte(c.jcs)) {
				t.Fatalf("hand-written JCS fragment %q is not valid JSON", c.jcs)
			}
			var decoded string
			if err := json.Unmarshal([]byte(c.jcs), &decoded); err != nil || decoded != c.target {
				t.Fatalf("JCS fragment does not round-trip: %q, %v", decoded, err)
			}
			if !utf8.ValidString(c.target) {
				t.Fatal("test input must be valid UTF-8")
			}
		})
	}
}

// canonicalExpectation renders the whole canonical payload around a
// targetVersion fragment, with every other byte written out literally so the
// expectation does not depend on quoteJSON or any other production helper.
func canonicalExpectation(schemaRevision, targetFragment string) string {
	return `{"casks":{"admission":"open","allowed":[],"prohibited":[],"required":[]},` +
		`"formulae":{"admission":"open","allowed":[],"prohibited":[],"required":["homebrew/core/git"]},` +
		`"schemaRevision":"` + schemaRevision + `","upgradeSafety":{"packages":[{"blockingBehavior":"proceed",` +
		`"blockingProcesses":[],"deadlineAt":1785753600,"package":{"identity":"homebrew/core/git","kind":"formula"},` +
		`"targetVersion":` + targetFragment + `,"upgradeRequirementId":"00112233-4455-6677-8899-aabbccddeeff"}],` +
		`"quietHours":{"endMinute":120,"startMinute":60,"timeZone":"Europe/London"}}}`
}

// policyPayloadJSON is the transport form of the payload. The targetVersion
// is encoded by encoding/json, which decodes back to the exact input text.
func policyPayloadJSON(t *testing.T, schemaRevision, target string) []byte {
	t.Helper()
	version, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"schemaRevision":"` + schemaRevision + `",` +
		`"formulae":{"admission":"open","allowed":[],"required":["homebrew/core/git"],"prohibited":[]},` +
		`"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},` +
		`"upgradeSafety":{"quietHours":{"startMinute":60,"endMinute":120,"timeZone":"Europe/London"},` +
		`"packages":[{"package":{"kind":"formula","identity":"homebrew/core/git"},"targetVersion":` + string(version) + `,` +
		`"upgradeRequirementId":"00112233-4455-6677-8899-aabbccddeeff","deadlineAt":1785753600,` +
		`"blockingBehavior":"proceed","blockingProcesses":[]}]}}`)
}

// assertRFC8785Canonical checks the whole canonical payload against the
// hand-written RFC 8785 fragment and the encoding/json shim, and checks it is
// no longer the legacy strconv.Quote form where the two differ.
func assertRFC8785Canonical(t *testing.T, version string, c quotingCase, schemaRevision string, actual []byte) {
	t.Helper()
	handWritten := canonicalExpectation(schemaRevision, c.jcs)
	shim := canonicalExpectation(schemaRevision, jcsString(t, c.target))
	if string(actual) != handWritten || string(actual) != shim {
		t.Fatalf("%s canonical bytes are not RFC 8785 for targetVersion %q\n  rfc8785: %q\n  actual:  %q", version, c.target, handWritten, actual)
	}
	if c.differs && string(actual) == canonicalExpectation(schemaRevision, c.legacyGo) {
		t.Fatalf("%s still emits the legacy strconv.Quote form %q", version, c.legacyGo)
	}
	if !json.Valid(actual) {
		t.Fatalf("%s canonical bytes are not valid JSON: %q", version, actual)
	}
}

func TestEffectivePolicyV2CanonicalQuotingIsRFC8785(t *testing.T) {
	t.Parallel()
	for _, c := range quotingCases() {
		t.Run(c.name, func(t *testing.T) {
			payload, err := DecodeEffectivePolicyPayloadV2(policyPayloadJSON(t, "brewmdm.effective-policy/v2", c.target))
			if err != nil {
				t.Fatalf("schema-valid targetVersion %q was refused: %v", c.target, err)
			}
			if got := payload.UpgradeSafety.Packages[0].TargetVersion; got != c.target {
				t.Fatalf("decoded targetVersion %q, want %q", got, c.target)
			}
			actual, err := CanonicalizeEffectivePolicyPayloadV2(payload)
			if err != nil {
				t.Fatal(err)
			}
			assertRFC8785Canonical(t, "v2", c, "brewmdm.effective-policy/v2", actual)
		})
	}
}

func TestEffectivePolicyV3CanonicalQuotingIsRFC8785(t *testing.T) {
	t.Parallel()
	for _, c := range quotingCases() {
		t.Run(c.name, func(t *testing.T) {
			var payload EffectivePolicyPayloadV3
			if err := json.Unmarshal(policyPayloadJSON(t, "brewmdm.effective-policy/v3", c.target), &payload); err != nil {
				t.Fatal(err)
			}
			actual, err := CanonicalizeEffectivePolicyPayloadV3(payload)
			if err != nil {
				t.Fatalf("schema-valid targetVersion %q was refused: %v", c.target, err)
			}
			assertRFC8785Canonical(t, "v3", c, "brewmdm.effective-policy/v3", actual)
		})
	}
}

// TestEffectivePolicyCanonicalQuotingSignedPreimageConsequence pins the
// acceptance side: a transport bundle whose digest and length were computed
// over the RFC 8785 bytes (what Go, Swift and TypeScript all write) is
// accepted, and one computed over the legacy strconv.Quote bytes is refused
// exactly when the two differ.
func TestEffectivePolicyCanonicalQuotingSignedPreimageConsequence(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../vectors/valid/effective-policy-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatal(err)
	}
	build := func(t *testing.T, version int, schemaRevision, target string, canonical string) []byte {
		t.Helper()
		var bundle map[string]any
		encoded, _ := json.Marshal(root["bundle"])
		if err := json.Unmarshal(encoded, &bundle); err != nil {
			t.Fatal(err)
		}
		var payload map[string]any
		if err := json.Unmarshal(policyPayloadJSON(t, schemaRevision, target), &payload); err != nil {
			t.Fatal(err)
		}
		bundle["payload"] = payload
		if version == 3 {
			bundle["schemaId"] = EffectivePolicySchemaIDV3
			bundle["protocolVersion"] = float64(3)
		}
		digest := sha256.Sum256([]byte(canonical))
		bundle["canonicalPayloadLength"] = float64(len(canonical))
		bundle["canonicalPayloadSha256"] = encodeBase64URL(digest[:])
		out, err := json.Marshal(bundle)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, c := range quotingCases() {
		t.Run(c.name, func(t *testing.T) {
			for _, v := range []struct {
				version        int
				schemaRevision string
				decode         func([]byte) error
			}{
				{2, "brewmdm.effective-policy/v2", func(raw []byte) error { _, err := DecodeEffectivePolicyTransportV2(raw); return err }},
				{3, "brewmdm.effective-policy/v3", func(raw []byte) error { _, err := DecodeEffectivePolicyTransportV3(raw, nil); return err }},
			} {
				jcsBytes := canonicalExpectation(v.schemaRevision, c.jcs)
				legacyBytes := canonicalExpectation(v.schemaRevision, c.legacyGo)
				if err := v.decode(build(t, v.version, v.schemaRevision, c.target, jcsBytes)); err != nil {
					t.Fatalf("v%d refused a bundle whose digest covers the RFC 8785 bytes: %v", v.version, err)
				}
				err := v.decode(build(t, v.version, v.schemaRevision, c.target, legacyBytes))
				if c.differs && err == nil {
					t.Fatalf("v%d accepted a bundle whose digest covers the legacy strconv.Quote bytes %q", v.version, legacyBytes)
				}
				if !c.differs && err != nil {
					t.Fatalf("v%d refused a bundle whose RFC 8785 and legacy bytes are identical: %v", v.version, err)
				}
			}
		})
	}
}

// TestEffectivePolicyCanonicalQuotingSharedVector runs the language-neutral
// canonicalQuoting cases that the Swift and TypeScript suites also run, so the
// three writers are held to the same bytes, length and digest. Every case must
// match one hand-written case above, and every hand-written case must be in
// the vector, so neither list can drift.
func TestEffectivePolicyCanonicalQuotingSharedVector(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("../../vectors/valid/effective-policy-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		UpgradeSafetyCanonicalization struct {
			Payload map[string]any `json:"payload"`
		} `json:"upgradeSafetyCanonicalization"`
		CanonicalQuoting struct {
			Cases []struct {
				ID                     string `json:"id"`
				TargetVersion          string `json:"targetVersion"`
				CanonicalPayload       string `json:"canonicalPayload"`
				CanonicalPayloadSHA256 string `json:"canonicalPayloadSha256"`
				CanonicalPayloadLength uint64 `json:"canonicalPayloadLength"`
			} `json:"cases"`
		} `json:"canonicalQuoting"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	hand := map[string]quotingCase{}
	for _, c := range quotingCases() {
		hand[strings.ReplaceAll(c.name, "_", "-")] = c
	}
	if len(vector.CanonicalQuoting.Cases) != len(hand) {
		t.Fatalf("vector has %d canonicalQuoting cases, the hand-written list has %d", len(vector.CanonicalQuoting.Cases), len(hand))
	}
	for _, entry := range vector.CanonicalQuoting.Cases {
		t.Run(entry.ID, func(t *testing.T) {
			c, ok := hand[entry.ID]
			if !ok {
				t.Fatalf("vector case %s has no hand-written counterpart", entry.ID)
			}
			if entry.TargetVersion != c.target {
				t.Fatalf("vector targetVersion %q, hand-written %q", entry.TargetVersion, c.target)
			}
			// The vector payload is the shared base with only targetVersion
			// replaced; it goes through the transport decoder like any payload.
			base, err := json.Marshal(vector.UpgradeSafetyCanonicalization.Payload)
			if err != nil {
				t.Fatal(err)
			}
			var object map[string]any
			if err := json.Unmarshal(base, &object); err != nil {
				t.Fatal(err)
			}
			object["upgradeSafety"].(map[string]any)["packages"].([]any)[0].(map[string]any)["targetVersion"] = entry.TargetVersion
			encoded, err := json.Marshal(object)
			if err != nil {
				t.Fatal(err)
			}
			payload, err := DecodeEffectivePolicyPayloadV2(encoded)
			if err != nil {
				t.Fatalf("vector payload refused: %v", err)
			}
			if got := payload.UpgradeSafety.Packages[0].TargetVersion; got != c.target {
				t.Fatalf("vector targetVersion %q, hand-written %q", got, c.target)
			}
			if entry.CanonicalPayload != canonicalExpectation("brewmdm.effective-policy/v2", c.jcs) {
				t.Fatalf("vector canonicalPayload disagrees with the hand-written RFC 8785 fragment %q", c.jcs)
			}
			actual, err := CanonicalizeEffectivePolicyPayloadV2(payload)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(actual)
			if string(actual) != entry.CanonicalPayload || uint64(len(actual)) != entry.CanonicalPayloadLength || encodeBase64URL(digest[:]) != entry.CanonicalPayloadSHA256 {
				t.Fatalf("Go canonical payload differs from the shared vector\n  vector: %q\n  actual: %q", entry.CanonicalPayload, actual)
			}
		})
	}
}

// TestEffectivePolicyCanonicalQuotingRefusesInvalidUTF8 covers a payload built
// in Go rather than decoded: RFC 8785 is defined over Unicode text, so a
// targetVersion holding invalid UTF-8 has no canonical form and is refused
// instead of being written as bytes no JSON reader accepts.
func TestEffectivePolicyCanonicalQuotingRefusesInvalidUTF8(t *testing.T) {
	t.Parallel()
	payload, err := DecodeEffectivePolicyPayloadV2(policyPayloadJSON(t, "brewmdm.effective-policy/v2", "1.0"))
	if err != nil {
		t.Fatal(err)
	}
	payload.UpgradeSafety.Packages[0].TargetVersion = "1.0\xffbeta"
	if encoded, err := CanonicalizeEffectivePolicyPayloadV2(payload); err == nil {
		t.Fatalf("v2 canonicalised invalid UTF-8 as %q", encoded)
	}
	var payloadV3 EffectivePolicyPayloadV3
	if err := json.Unmarshal(policyPayloadJSON(t, "brewmdm.effective-policy/v3", "1.0"), &payloadV3); err != nil {
		t.Fatal(err)
	}
	payloadV3.UpgradeSafety.Packages[0].TargetVersion = "1.0\xffbeta"
	if encoded, err := CanonicalizeEffectivePolicyPayloadV3(payloadV3); err == nil {
		t.Fatalf("v3 canonicalised invalid UTF-8 as %q", encoded)
	}
}

package protocol

// Characterisation of the legacy effective-policy canonical string quoting
// (issue #67). No repair is made here: quoteJSON in effective_policy.go is
// strconv.Quote, which writes Go escapes, not JSON escapes. The upgradeSafety
// section of the v2 and v3 canonical payloads renders targetVersion through
// it (v4 is out of scope), so this file pins what the code emits today and
// compares each case with an independent RFC 8785 (JCS) encoding.
//
// Schema-valid targetVersion text is any string of 1 to 8192 UTF-8 bytes, so
// every input below is accepted by DecodeEffectivePolicyPayloadV2 and the v3
// validator.
//
// Inputs where strconv.Quote and RFC 8785 differ (Go emitted / JCS):
//
//	U+0000 and U+0001..U+001F except \b \t \n \f \r:  \x00 \x01 \x1f / \u0000 \u0001 \u001f
//	U+000B vertical tab:                              \v / \u000b
//	U+007F delete:                                    \x7f / literal byte 0x7f
//	U+0085 next line:                                 \u0085 / literal U+0085
//	U+00A0 no-break space, U+00AD soft hyphen, U+FEFF: \u00a0 \u00ad \ufeff / literal
//	U+2028 and U+2029 separators:                     \u2028 \u2029 / literal
//	U+E000 private use:                               \ue000 / literal
//	U+E0001 language tag (non-BMP, not printable):    \U000e0001 / literal
//
// strconv.Quote escapes everything strconv.IsPrint rejects, while RFC 8785
// (like ECMAScript JSON.stringify) escapes only the C0 controls and writes
// every other scalar as literal UTF-8. Inputs that agree: HTML-sensitive
// characters (<, >, &, apostrophe), an escaped literal (quote, backslash,
// \b \t \n \f \r), a literal backslash followed by text that looks like an
// escape, and printable non-ASCII text including non-BMP scalars.
//
// Meaning for signed preimages. The canonical payload bytes are hashed
// (canonicalPayloadSha256) and the digest is framed into the signed bytes, so
// a byte difference is a different preimage. The Swift writer
// (canonicalJSONString in EffectivePolicyProtocol.swift) and the TypeScript
// writer (JSON.stringify in effective-policy.ts) both emit the RFC 8785 form
// for these inputs; only Go differs. Consequences, all pinned below:
//
//   - A Go-built bundle for a differing input carries a digest over Go bytes.
//     A Swift or TypeScript consumer recomputes the digest from the decoded
//     payload, gets different bytes and refuses the bundle (fail closed, but
//     the device never applies the upgrade-safety section).
//   - A bundle whose digest was computed with RFC 8785 bytes is refused by the
//     Go decoder for the same inputs.
//   - For \x00, \x01, \x1f, \v, \x7f and \U000e0001 the Go output is not valid
//     JSON at all, so the canonical payload cannot be parsed back by a
//     conforming JSON reader.
//
// A repair (make quoteJSON emit RFC 8785 strings) changes the canonical bytes
// and digests for the differing inputs only. That is a wire-visible change
// needing separate approval and a protocol cut. When it is approved, this file
// is the change record: flip each differing case's pinned Go fragment to its
// JCS fragment in the same reviewed commit.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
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
	name     string
	target   string
	pinnedGo string // what quoteJSON emits today
	jcs      string // RFC 8785 string, written out by hand
	differs  bool
	validGo  bool // whether the Go fragment is itself valid JSON
}

func quotingCases() []quotingCase {
	return []quotingCase{
		{name: "control_u0001", target: "1.0\x01beta", pinnedGo: `"1.0\x01beta"`, jcs: `"1.0\u0001beta"`, differs: true},
		{name: "control_u001f", target: "1.0\x1fbeta", pinnedGo: `"1.0\x1fbeta"`, jcs: `"1.0\u001fbeta"`, differs: true},
		{name: "control_u0000", target: "1.0\x00beta", pinnedGo: `"1.0\x00beta"`, jcs: `"1.0\u0000beta"`, differs: true},
		{name: "vertical_tab_u000b", target: "1.0\vbeta", pinnedGo: `"1.0\vbeta"`, jcs: `"1.0\u000bbeta"`, differs: true},
		{name: "delete_u007f", target: "1.0\x7fbeta", pinnedGo: `"1.0\x7fbeta"`, jcs: "\"1.0\x7fbeta\"", differs: true},
		{name: "next_line_u0085", target: "1.0\u0085beta", pinnedGo: `"1.0\u0085beta"`, jcs: "\"1.0\u0085beta\"", differs: true, validGo: true},
		{name: "line_separator_u2028", target: "1.0\u2028beta", pinnedGo: `"1.0\u2028beta"`, jcs: "\"1.0\u2028beta\"", differs: true, validGo: true},
		{name: "paragraph_separator_u2029", target: "1.0\u2029beta", pinnedGo: `"1.0\u2029beta"`, jcs: "\"1.0\u2029beta\"", differs: true, validGo: true},
		{name: "no_break_space_u00a0", target: "1.0\u00a0beta", pinnedGo: `"1.0\u00a0beta"`, jcs: "\"1.0\u00a0beta\"", differs: true, validGo: true},
		{name: "soft_hyphen_u00ad", target: "1.0\u00adbeta", pinnedGo: `"1.0\u00adbeta"`, jcs: "\"1.0\u00adbeta\"", differs: true, validGo: true},
		{name: "byte_order_mark_ufeff", target: "1.0\ufeffbeta", pinnedGo: `"1.0\ufeffbeta"`, jcs: "\"1.0\ufeffbeta\"", differs: true, validGo: true},
		{name: "private_use_ue000", target: "1.0\ue000beta", pinnedGo: `"1.0\ue000beta"`, jcs: "\"1.0\ue000beta\"", differs: true, validGo: true},
		{name: "language_tag_u_e0001", target: "1.0\U000e0001beta", pinnedGo: `"1.0\U000e0001beta"`, jcs: "\"1.0\U000e0001beta\"", differs: true},
		{name: "html_sensitive_agree", target: "1.0<b>&rc'", pinnedGo: `"1.0<b>&rc'"`, jcs: `"1.0<b>&rc'"`, validGo: true},
		{name: "escaped_literal_agree", target: "2.0\"beta\"\\candidate\n\t\r\b\f1", pinnedGo: `"2.0\"beta\"\\candidate\n\t\r\b\f1"`, jcs: `"2.0\"beta\"\\candidate\n\t\r\b\f1"`, validGo: true},
		{name: "literal_backslash_u2028_agree", target: `1.0\u2028beta`, pinnedGo: `"1.0\\u2028beta"`, jcs: `"1.0\\u2028beta"`, validGo: true},
		{name: "printable_non_ascii_agree", target: "1.0-é日本語😀", pinnedGo: "\"1.0-é日本語😀\"", jcs: "\"1.0-é日本語😀\"", validGo: true},
	}
}

func TestEffectivePolicyQuotingJCSShimMatchesHandWrittenFragments(t *testing.T) {
	t.Parallel()
	for _, c := range quotingCases() {
		t.Run(c.name, func(t *testing.T) {
			if got := jcsString(t, c.target); got != c.jcs {
				t.Fatalf("jcs shim for %q: got %q, hand-written %q", c.target, got, c.jcs)
			}
			if c.differs != (c.pinnedGo != c.jcs) {
				t.Fatalf("differs=%t disagrees with the pinned and JCS fragments", c.differs)
			}
			if c.validGo != json.Valid([]byte(c.pinnedGo)) {
				t.Fatalf("validGo=%t but json.Valid(%q)=%t", c.validGo, c.pinnedGo, json.Valid([]byte(c.pinnedGo)))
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

func reportQuotingCase(t *testing.T, c quotingCase, expected, actual string) {
	t.Helper()
	if c.differs {
		t.Logf("DIFFERS %s: targetVersion %q\n  rfc8785 expected: %q\n  quoteJSON actual: %q", c.name, c.target, expected, actual)
	} else {
		t.Logf("agrees %s: targetVersion %q -> %q", c.name, c.target, actual)
	}
}

func TestEffectivePolicyV2CanonicalQuotingCharacterisation(t *testing.T) {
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
			expected := canonicalExpectation("brewmdm.effective-policy/v2", jcsString(t, c.target))
			pinned := canonicalExpectation("brewmdm.effective-policy/v2", c.pinnedGo)
			reportQuotingCase(t, c, expected, string(actual))
			if string(actual) != pinned {
				t.Fatalf("v2 canonical bytes changed: quoteJSON no longer emits the pinned form\n  pinned: %q\n  actual: %q", pinned, actual)
			}
			if agrees := string(actual) == expected; agrees == c.differs {
				t.Fatalf("v2 agreement with RFC 8785 is %t, expected %t\n  rfc8785: %q\n  actual:  %q", agrees, !c.differs, expected, actual)
			}
			if json.Valid(actual) != c.validGo {
				t.Fatalf("json.Valid(canonical bytes) = %t, expected %t for %s", json.Valid(actual), c.validGo, c.name)
			}
		})
	}
}

func TestEffectivePolicyV3CanonicalQuotingCharacterisation(t *testing.T) {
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
			expected := canonicalExpectation("brewmdm.effective-policy/v3", jcsString(t, c.target))
			pinned := canonicalExpectation("brewmdm.effective-policy/v3", c.pinnedGo)
			reportQuotingCase(t, c, expected, string(actual))
			if string(actual) != pinned {
				t.Fatalf("v3 canonical bytes changed: quoteJSON no longer emits the pinned form\n  pinned: %q\n  actual: %q", pinned, actual)
			}
			if agrees := string(actual) == expected; agrees == c.differs {
				t.Fatalf("v3 agreement with RFC 8785 is %t, expected %t\n  rfc8785: %q\n  actual:  %q", agrees, !c.differs, expected, actual)
			}
		})
	}
}

// TestEffectivePolicyCanonicalQuotingSignedPreimageConsequence pins the
// acceptance side: a transport bundle whose digest and length were computed
// over the bytes Go emits today is accepted, and one computed over the RFC 8785
// bytes (what the Swift and TypeScript writers produce) is refused exactly
// when the two differ.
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
			goBytes := canonicalExpectation("brewmdm.effective-policy/v2", c.pinnedGo)
			jcsBytes := canonicalExpectation("brewmdm.effective-policy/v2", c.jcs)
			if _, err := DecodeEffectivePolicyTransportV2(build(t, 2, "brewmdm.effective-policy/v2", c.target, goBytes)); err != nil {
				t.Fatalf("v2 refused a bundle whose digest covers the Go bytes: %v", err)
			}
			_, err := DecodeEffectivePolicyTransportV2(build(t, 2, "brewmdm.effective-policy/v2", c.target, jcsBytes))
			if c.differs && err == nil {
				t.Fatalf("v2 accepted a bundle whose digest covers the RFC 8785 bytes %q", jcsBytes)
			}
			if !c.differs && err != nil {
				t.Fatalf("v2 refused a bundle whose RFC 8785 and Go bytes are identical: %v", err)
			}

			goBytesV3 := canonicalExpectation("brewmdm.effective-policy/v3", c.pinnedGo)
			jcsBytesV3 := canonicalExpectation("brewmdm.effective-policy/v3", c.jcs)
			if _, err := DecodeEffectivePolicyTransportV3(build(t, 3, "brewmdm.effective-policy/v3", c.target, goBytesV3), nil); err != nil {
				t.Fatalf("v3 refused a bundle whose digest covers the Go bytes: %v", err)
			}
			_, err = DecodeEffectivePolicyTransportV3(build(t, 3, "brewmdm.effective-policy/v3", c.target, jcsBytesV3), nil)
			if c.differs && err == nil {
				t.Fatalf("v3 accepted a bundle whose digest covers the RFC 8785 bytes %q", jcsBytesV3)
			}
			if !c.differs && err != nil {
				t.Fatalf("v3 refused a bundle whose RFC 8785 and Go bytes are identical: %v", err)
			}
		})
	}
}

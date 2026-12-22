package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

type managedScriptPolicyVectorV6 struct {
	PublicKey        string          `json:"publicKey"`
	Bundle           json.RawMessage `json:"bundle"`
	CanonicalPayload string          `json:"canonicalPayload"`
	SignatureFrames  []string        `json:"signatureFrames"`
	SignedBytesHex   string          `json:"signedBytesHex"`
}

var managedScriptsReaderV6 = []string{deviceauthv2.ManagedScriptsReaderCapabilityV2}

func readManagedScriptFileV6(t *testing.T, path string, value any) []byte {
	t.Helper()
	raw, err := os.ReadFile("../../" + path)
	if err != nil {
		t.Fatal(err)
	}
	if value != nil {
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		if err := decoder.Decode(value); err != nil {
			t.Fatal(err)
		}
	}
	return raw
}

func managedScriptPolicyV6(t *testing.T) (managedScriptPolicyVectorV6, EffectivePolicyBundleV6) {
	t.Helper()
	var vector managedScriptPolicyVectorV6
	readManagedScriptFileV6(t, "vectors/valid/effective-policy-v6.json", &vector)
	bundle, err := DecodeEffectivePolicyTransportV6(vector.Bundle, managedScriptsReaderV6)
	if err != nil {
		t.Fatalf("signed v6 vector refused: %v", err)
	}
	return vector, bundle
}

func marshalManagedScriptJSONV6(t *testing.T, value any) []byte {
	t.Helper()
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		t.Fatal(err)
	}
	return bytes.TrimSuffix(output.Bytes(), []byte("\n"))
}

// rebindManagedScriptPolicyV6 recomputes the payload binding with an
// independent sorted-key encoding, so a refusal cannot come from a stale digest.
func rebindManagedScriptPolicyV6(t *testing.T, bundle map[string]any) []byte {
	t.Helper()
	payload := marshalManagedScriptJSONV6(t, bundle["payload"])
	digest := sha256.Sum256(payload)
	bundle["canonicalPayloadSha256"] = base64.RawURLEncoding.EncodeToString(digest[:])
	bundle["canonicalPayloadLength"] = len(payload)
	return marshalManagedScriptJSONV6(t, bundle)
}

func genericManagedScriptJSONV6(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value map[string]any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func setManagedScriptPathV6(t *testing.T, root any, path []any, value any, remove bool) {
	t.Helper()
	parent := root
	for i, step := range path {
		last := i == len(path)-1
		switch node := parent.(type) {
		case map[string]any:
			key := step.(string)
			if last {
				if remove {
					delete(node, key)
				} else {
					node[key] = value
				}
				return
			}
			parent = node[key]
		case []any:
			index, err := step.(json.Number).Int64()
			if err != nil || last {
				t.Fatalf("bad path %v", path)
			}
			parent = node[index]
		default:
			t.Fatalf("bad path %v", path)
		}
	}
}

func TestManagedScriptLimitsComeFromLimitsFile(t *testing.T) {
	var generic struct {
		Defs map[string]map[string]any `json:"$defs"`
	}
	readManagedScriptFileV6(t, "schema/managed-script-limits.v1.json", &generic)
	number := func(def, word string) string {
		value, ok := generic.Defs[def][word].(json.Number)
		if !ok {
			t.Fatalf("%s.%s is not a number in the limits file", def, word)
		}
		return value.String()
	}
	for _, c := range []struct {
		got       uint64
		def, word string
	}{
		{ManagedScriptV1AdminScriptsPerPolicy, "adminCount", "maxContains"},
		{ManagedScriptV1AttributeScriptsPerPolicy, "attributeCount", "maxContains"},
		{ManagedScriptV1AdminBodyMinimumBytes, "adminBody", "minLength"},
		{ManagedScriptV1AdminBodyUTF8Bytes, "adminBody", "maxLength"},
		{ManagedScriptV1AttributeBodyMinimumBytes, "attributeBody", "minLength"},
		{ManagedScriptV1AttributeBodyUTF8Bytes, "attributeBody", "maxLength"},
		{ManagedScriptV1AdminTimeoutMillisecondsMinimum, "adminTimeoutMilliseconds", "minimum"},
		{ManagedScriptV1AdminTimeoutMillisecondsMaximum, "adminTimeoutMilliseconds", "maximum"},
		{ManagedScriptV1AttributeTimeoutMillisecondsMinimum, "attributeTimeoutMilliseconds", "minimum"},
		{ManagedScriptV1AttributeTimeoutMillisecondsMaximum, "attributeTimeoutMilliseconds", "maximum"},
		{ManagedScriptV1AdminOutputBytesPerStreamMinimum, "adminOutputBytesPerStream", "minimum"},
		{ManagedScriptV1AdminOutputBytesPerStreamMaximum, "adminOutputBytesPerStream", "maximum"},
		{ManagedScriptV1AttributeOutputBytesPerStreamMinimum, "attributeOutputBytesPerStream", "minimum"},
		{ManagedScriptV1AttributeOutputBytesPerStreamMaximum, "attributeOutputBytesPerStream", "maximum"},
		{ManagedScriptV1AdminOutputTextUTF8Bytes, "adminOutputText", "maxLength"},
		{ManagedScriptV1AttributeOutputTextUTF8Bytes, "attributeOutputText", "maxLength"},
		{ManagedScriptV1AdminIntervalSecondsMinimum, "adminIntervalSeconds", "minimum"},
		{ManagedScriptV1AdminIntervalSecondsMaximum, "adminIntervalSeconds", "maximum"},
		{ManagedScriptV1AttributeIntervalSecondsMinimum, "attributeIntervalSeconds", "minimum"},
		{ManagedScriptV1AttributeIntervalSecondsMaximum, "attributeIntervalSeconds", "maximum"},
		{ManagedScriptV1AdminResultIngressBytes, "adminResultIngressBytes", "maximum"},
		{ManagedScriptV1AttributeResultIngressBytes, "attributeResultIngressBytes", "maximum"},
		{ManagedScriptV1DurationMillisecondsMinimum, "durationMilliseconds", "minimum"},
		{ManagedScriptV1DurationMillisecondsMaximum, "durationMilliseconds", "maximum"},
		{ManagedScriptV1ExitCodeMinimum, "exitCode", "minimum"},
		{ManagedScriptV1ExitCodeMaximum, "exitCode", "maximum"},
		{ManagedScriptV1SignalMinimum, "signal", "minimum"},
		{ManagedScriptV1SignalMaximum, "signal", "maximum"},
		{ManagedScriptV1AttributeStringUTF8Bytes, "attributeString", "maxLength"},
	} {
		if want := number(c.def, c.word); want != new(big.Int).SetUint64(c.got).String() {
			t.Errorf("%s.%s: binding %d, limits file %s", c.def, c.word, c.got, want)
		}
	}
	if number("attributeInteger", "minimum") != big.NewInt(ManagedScriptV1AttributeIntegerMinimum).String() ||
		number("attributeInteger", "maximum") != big.NewInt(ManagedScriptV1AttributeIntegerMaximum).String() {
		t.Error("attribute integer range differs from the limits file")
	}
}

func TestEffectivePolicyV6SharedSignedVector(t *testing.T) {
	vector, bundle := managedScriptPolicyV6(t)
	if len(bundle.Payload.ManagedScripts) != 3 || bundle.Payload.ManagedScripts[2].ExecutionContext != ManagedScriptV2ExecutionContextSignedInUser {
		t.Fatalf("unexpected scripts %#v", bundle.Payload.ManagedScripts)
	}
	canonical, err := CanonicalizeEffectivePolicyPayloadV6(bundle.Payload)
	if err != nil || string(canonical) != vector.CanonicalPayload {
		t.Fatal("canonical payload differs from the independent reference", err)
	}
	signed, err := BuildEffectivePolicySignedBytesV6(bundle, managedScriptsReaderV6)
	if err != nil || hex.EncodeToString(signed) != vector.SignedBytesHex {
		t.Fatal("v6 preimage differs from the independent reference", err)
	}
	frames, err := parseFrames(signed, effectivePolicySignedFrames)
	if err != nil || len(frames) != len(vector.SignatureFrames) {
		t.Fatal("frames", err)
	}
	for i, frame := range frames {
		if hex.EncodeToString(frame) != vector.SignatureFrames[i] {
			t.Fatalf("frame %d", i)
		}
	}
	if ok, err := VerifyEffectivePolicySignatureV6(vector.PublicKey, bundle.Signatures[0].Signature, bundle, managedScriptsReaderV6); err != nil || !ok {
		t.Fatal("genuine P256 signature did not verify", err)
	}
	// Separate crypto verification prevents a builder/verifier pair from agreeing on the wrong preimage.
	key, err := decodeP256PublicKey(vector.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := decodeP1363Signature(bundle.Signatures[0].Signature)
	if err != nil {
		t.Fatal(err)
	}
	parsedKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signed)
	if !ecdsa.Verify(parsedKey, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("independent ECDSA verify")
	}
	encoded, err := EncodeEffectivePolicyTransportV6(bundle, managedScriptsReaderV6)
	if err != nil {
		t.Fatal(err)
	}
	again, err := DecodeEffectivePolicyTransportV6(encoded, managedScriptsReaderV6)
	if err != nil || !reflect.DeepEqual(again, bundle) || !bytes.Contains(encoded, []byte(vector.CanonicalPayload)) {
		t.Fatal("v6 transport did not round trip with its canonical payload", err)
	}
	for _, capabilities := range [][]string{nil, {"managed-scripts-reader/v1"}, {deviceauthv2.ManagedTapTrustReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1}} {
		if _, err := DecodeEffectivePolicyTransportV6(vector.Bundle, capabilities); err == nil {
			t.Fatalf("v6 accepted without managed-scripts-reader/v2: %v", capabilities)
		}
		if _, err := BuildEffectivePolicySignedBytesV6(bundle, capabilities); err == nil {
			t.Fatalf("v6 preimage built without managed-scripts-reader/v2: %v", capabilities)
		}
	}
}

// A changed context must change the signed bytes; it is never an unsigned default.
func TestEffectivePolicyV6ContextChangeBreaksBindingThenSignature(t *testing.T) {
	vector, _ := managedScriptPolicyV6(t)
	control, err := DecodeEffectivePolicyTransportV6(rebindManagedScriptPolicyV6(t, genericManagedScriptJSONV6(t, vector.Bundle)), managedScriptsReaderV6)
	if err != nil {
		t.Fatal("independent rebinding control refused", err)
	}
	if ok, _ := VerifyEffectivePolicySignatureV6(vector.PublicKey, control.Signatures[0].Signature, control, managedScriptsReaderV6); !ok {
		t.Fatal("rebinding control changed the signed bytes")
	}
	generic := genericManagedScriptJSONV6(t, vector.Bundle)
	generic["payload"].(map[string]any)["managedScripts"].([]any)[2].(map[string]any)["executionContext"] = ManagedScriptV2ExecutionContextCoordinatorRoot
	if _, err := DecodeEffectivePolicyTransportV6(marshalManagedScriptJSONV6(t, generic), managedScriptsReaderV6); err == nil {
		t.Fatal("changed context accepted under the old payload digest")
	}
	changed, err := DecodeEffectivePolicyTransportV6(rebindManagedScriptPolicyV6(t, generic), managedScriptsReaderV6)
	if err != nil {
		t.Fatal("rehashed context change is still a well-formed candidate", err)
	}
	if ok, err := VerifyEffectivePolicySignatureV6(vector.PublicKey, changed.Signatures[0].Signature, changed, managedScriptsReaderV6); ok || err != nil {
		t.Fatal("rehashing changed a signed-in-user selection without the signature failing", err)
	}
}

func decodeManagedScriptValueV6(t *testing.T, raw *json.RawMessage) any {
	t.Helper()
	if raw == nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(*raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestEffectivePolicyV6RefusesSharedInvalidEntries(t *testing.T) {
	vector, _ := managedScriptPolicyV6(t)
	var entries map[string]struct {
		ScriptID string `json:"scriptId"`
	}
	readManagedScriptFileV6(t, "vectors/valid/managed-script-contexts-v2.json", &entries)
	var contexts []struct {
		ID    string           `json:"id"`
		Entry string           `json:"entry"`
		Key   string           `json:"key"`
		Value *json.RawMessage `json:"value"`
	}
	readManagedScriptFileV6(t, "vectors/invalid/managed-script-contexts-v2.json", &contexts)
	var legacy struct {
		Policy []struct {
			ID    string           `json:"id"`
			Path  []any            `json:"path"`
			Value *json.RawMessage `json:"value"`
		} `json:"policy"`
	}
	readManagedScriptFileV6(t, "vectors/invalid/managed-script-v1.json", &legacy)
	if len(contexts) == 0 || len(legacy.Policy) == 0 {
		t.Fatal("empty invalid corpus")
	}
	for _, c := range contexts {
		generic := genericManagedScriptJSONV6(t, vector.Bundle)
		found := false
		for _, entry := range generic["payload"].(map[string]any)["managedScripts"].([]any) {
			object := entry.(map[string]any)
			if object["scriptId"] == entries[c.Entry].ScriptID {
				setManagedScriptPathV6(t, object, []any{c.Key}, decodeManagedScriptValueV6(t, c.Value), c.Value == nil)
				found = true
			}
		}
		if !found {
			t.Fatalf("%s: no entry %s", c.ID, c.Entry)
		}
		if _, err := DecodeEffectivePolicyTransportV6(rebindManagedScriptPolicyV6(t, generic), managedScriptsReaderV6); err == nil {
			t.Errorf("%s: accepted", c.ID)
		}
	}
	for _, c := range legacy.Policy {
		generic := genericManagedScriptJSONV6(t, vector.Bundle)
		setManagedScriptPathV6(t, generic, c.Path, decodeManagedScriptValueV6(t, c.Value), c.Value == nil)
		if _, err := DecodeEffectivePolicyTransportV6(rebindManagedScriptPolicyV6(t, generic), managedScriptsReaderV6); err == nil {
			t.Errorf("%s: accepted", c.ID)
		}
	}
}

func cloneManagedScriptsV2(entries []ManagedScriptV2) []ManagedScriptV2 {
	clone := make([]ManagedScriptV2, len(entries))
	for i, entry := range entries {
		clone[i] = entry
		if entry.Schedule.IntervalSeconds != nil {
			interval := *entry.Schedule.IntervalSeconds
			clone[i].Schedule.IntervalSeconds = &interval
		}
		if entry.Attribute != nil {
			attribute := *entry.Attribute
			clone[i].Attribute = &attribute
		}
	}
	return clone
}

func fillManagedScriptBytesV1(size uint64) string {
	const glyph = "é"
	return strings.Repeat(glyph, int(size)/len(glyph)) + strings.Repeat("x", int(size)%len(glyph))
}

type managedScriptEntryBoundsCaseV1 struct {
	index                                                                                                int
	body, timeoutMinimum, timeoutMaximum, outputMinimum, outputMaximum, intervalMinimum, intervalMaximum uint64
}

func TestManagedScriptsV2ApplyLimitsFileBounds(t *testing.T) {
	_, bundle := managedScriptPolicyV6(t)
	base := bundle.Payload.ManagedScripts
	if ValidateManagedScriptsV2(base) != nil {
		t.Fatal("valid control refused")
	}
	pointer := func(value uint64) *uint64 { return &value }
	check := func(name string, accept bool, change func([]ManagedScriptV2) []ManagedScriptV2) {
		t.Helper()
		if err := ValidateManagedScriptsV2(change(cloneManagedScriptsV2(base))); (err == nil) != accept {
			t.Errorf("%s: accept=%v, got %v", name, accept, err)
		}
	}
	// base[0] is an administrator entry and base[1] an attribute entry.
	for _, c := range []managedScriptEntryBoundsCaseV1{
		{0, ManagedScriptV1AdminBodyUTF8Bytes, ManagedScriptV1AdminTimeoutMillisecondsMinimum, ManagedScriptV1AdminTimeoutMillisecondsMaximum, ManagedScriptV1AdminOutputBytesPerStreamMinimum, ManagedScriptV1AdminOutputBytesPerStreamMaximum, ManagedScriptV1AdminIntervalSecondsMinimum, ManagedScriptV1AdminIntervalSecondsMaximum},
		{1, ManagedScriptV1AttributeBodyUTF8Bytes, ManagedScriptV1AttributeTimeoutMillisecondsMinimum, ManagedScriptV1AttributeTimeoutMillisecondsMaximum, ManagedScriptV1AttributeOutputBytesPerStreamMinimum, ManagedScriptV1AttributeOutputBytesPerStreamMaximum, ManagedScriptV1AttributeIntervalSecondsMinimum, ManagedScriptV1AttributeIntervalSecondsMaximum},
	} {
		i := c.index
		purpose := base[i].Purpose
		check(purpose+" body at byte limit", true, func(e []ManagedScriptV2) []ManagedScriptV2 { e[i].Body = fillManagedScriptBytesV1(c.body); return e })
		check(purpose+" body over byte limit", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
			e[i].Body = fillManagedScriptBytesV1(c.body) + "x"
			return e
		})
		check(purpose+" empty body", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[i].Body = ""; return e })
		check(purpose+" body with NUL", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[i].Body = "a\x00b"; return e })
		check(purpose+" body with invalid UTF-8", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[i].Body = "a\xffb"; return e })
		for _, bound := range []struct {
			name             string
			minimum, maximum uint64
			field            func(*ManagedScriptV2) *uint64
		}{
			{"timeout", c.timeoutMinimum, c.timeoutMaximum, func(e *ManagedScriptV2) *uint64 { return &e.RunLimits.TimeoutMilliseconds }},
			{"output", c.outputMinimum, c.outputMaximum, func(e *ManagedScriptV2) *uint64 { return &e.RunLimits.OutputBytesPerStream }},
		} {
			check(purpose+" "+bound.name+" minimum", true, func(e []ManagedScriptV2) []ManagedScriptV2 { *bound.field(&e[i]) = bound.minimum; return e })
			check(purpose+" "+bound.name+" maximum", true, func(e []ManagedScriptV2) []ManagedScriptV2 { *bound.field(&e[i]) = bound.maximum; return e })
			check(purpose+" "+bound.name+" under minimum", false, func(e []ManagedScriptV2) []ManagedScriptV2 { *bound.field(&e[i]) = bound.minimum - 1; return e })
			check(purpose+" "+bound.name+" over maximum", false, func(e []ManagedScriptV2) []ManagedScriptV2 { *bound.field(&e[i]) = bound.maximum + 1; return e })
		}
		recurring := func(interval uint64) func([]ManagedScriptV2) []ManagedScriptV2 {
			return func(e []ManagedScriptV2) []ManagedScriptV2 {
				e[i].Schedule = ManagedScriptScheduleV1{Kind: ManagedScriptV1ScheduleRecurring, IntervalSeconds: pointer(interval)}
				return e
			}
		}
		check(purpose+" interval minimum", true, recurring(c.intervalMinimum))
		check(purpose+" interval maximum", true, recurring(c.intervalMaximum))
		check(purpose+" interval under minimum", false, recurring(c.intervalMinimum-1))
		check(purpose+" interval over maximum", false, recurring(c.intervalMaximum+1))
		check(purpose+" recurring without interval", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
			e[i].Schedule = ManagedScriptScheduleV1{Kind: ManagedScriptV1ScheduleRecurring}
			return e
		})
		check(purpose+" once with interval", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
			e[i].Schedule = ManagedScriptScheduleV1{Kind: ManagedScriptV1ScheduleOnce, IntervalSeconds: pointer(c.intervalMinimum)}
			return e
		})
		check(purpose+" unknown interpreter", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[i].Interpreter = "/fixture/interpreter"; return e })
		check(purpose+" zero revision", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[i].ScriptRevision = 0; return e })
		// The fixture IDs are all digits, so the case check uses a single entry with a hex letter.
		check(purpose+" lowercase hex script ID", true, func(e []ManagedScriptV2) []ManagedScriptV2 {
			e[i].ScriptID = "1000000a-0000-4000-8000-000000000001"
			return e[i : i+1]
		})
		check(purpose+" uppercase script ID", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
			e[i].ScriptID = "1000000A-0000-4000-8000-000000000001"
			return e[i : i+1]
		})
	}
	check("attribute entry with coordinator-root", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
		e[1].ExecutionContext = ManagedScriptV2ExecutionContextCoordinatorRoot
		return e
	})
	check("administrator entry with the service account", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
		e[0].ExecutionContext = ManagedScriptV1ExecutionContextDaemonNonRoot
		return e
	})
	check("administrator entry with an attribute", false, func(e []ManagedScriptV2) []ManagedScriptV2 {
		e[0].Attribute = &ManagedScriptAttributeV1{DefinitionID: e[1].Attribute.DefinitionID, ValueType: e[1].Attribute.ValueType}
		return e
	})
	check("attribute entry without its attribute", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[1].Attribute = nil; return e })
	check("attribute entry with an unknown value type", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[1].Attribute.ValueType = "number"; return e })
	check("unsorted", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[0], e[1] = e[1], e[0]; return e })
	check("duplicate script ID", false, func(e []ManagedScriptV2) []ManagedScriptV2 { e[1].ScriptID = e[0].ScriptID; return e })
	check("empty list", false, func([]ManagedScriptV2) []ManagedScriptV2 { return []ManagedScriptV2{} })
	for _, c := range []struct {
		template int
		limit    uint64
	}{{0, ManagedScriptV1AdminScriptsPerPolicy}, {1, ManagedScriptV1AttributeScriptsPerPolicy}} {
		list := func(count uint64) func([]ManagedScriptV2) []ManagedScriptV2 {
			return func(e []ManagedScriptV2) []ManagedScriptV2 {
				out := make([]ManagedScriptV2, 0, count)
				for n := uint64(0); n < count; n++ {
					entry := cloneManagedScriptsV2(e[c.template : c.template+1])[0]
					entry.ScriptID = "50000000-0000-4000-8000-0000000000" + hex.EncodeToString([]byte{byte(n)})
					out = append(out, entry)
				}
				return out
			}
		}
		check(base[c.template].Purpose+" count at limit", true, list(c.limit))
		check(base[c.template].Purpose+" count over limit", false, list(c.limit+1))
	}
}

type managedScriptResultFixturesV1 map[string]map[string]any

func managedScriptResultsV1(t *testing.T, issued EffectivePolicyBundleV6) managedScriptResultFixturesV1 {
	t.Helper()
	var records managedScriptResultFixturesV1
	readManagedScriptFileV6(t, "vectors/valid/managed-script-result-v1.json", &records)
	for _, record := range records {
		record["effectiveRevision"] = issued.EffectiveRevision
		for _, entry := range issued.Payload.ManagedScripts {
			if entry.ScriptID == record["scriptId"] {
				record["scriptRevision"] = entry.ScriptRevision
			}
		}
	}
	var observations managedScriptResultFixturesV1
	readManagedScriptFileV6(t, "vectors/valid/managed-script-attribute-observations-v1.json", &observations)
	for name, record := range observations {
		records[name] = record
	}
	return records
}

func TestManagedScriptResultV1SharedVectorsDecodeEncodeAndBind(t *testing.T) {
	_, issued := managedScriptPolicyV6(t)
	records := managedScriptResultsV1(t, issued)
	if len(records) != 6 {
		t.Fatal("missing result fixtures")
	}
	for name, record := range records {
		result, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record))
		if err != nil {
			t.Fatalf("%s: refused: %v", name, err)
		}
		if err := VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, issued); err != nil {
			t.Fatalf("%s: did not bind: %v", name, err)
		}
		encoded, err := EncodeManagedScriptResultV1(result)
		if err != nil {
			t.Fatalf("%s: encode: %v", name, err)
		}
		again, err := DecodeManagedScriptResultV1(encoded)
		if err != nil || !reflect.DeepEqual(again, result) {
			t.Fatalf("%s: did not round trip: %v", name, err)
		}
		if name == "refused" && !bytes.Contains(encoded, []byte(`"stdout":null,"stderr":null`)) {
			t.Fatalf("refused result must keep explicit null streams: %s", encoded)
		}
	}
	var binding []struct {
		ID      string          `json:"id"`
		Fixture string          `json:"fixture"`
		Key     string          `json:"key"`
		Value   json.RawMessage `json:"value"`
		Refusal string          `json:"refusal"`
	}
	readManagedScriptFileV6(t, "vectors/invalid/managed-script-result-binding-v1.json", &binding)
	if len(binding) == 0 {
		t.Fatal("empty binding corpus")
	}
	for _, c := range binding {
		record := managedScriptResultsV1(t, issued)[c.Fixture]
		record[c.Key] = c.Value
		result, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record))
		if err != nil {
			t.Fatalf("%s: a schema-valid substitution must decode: %v", c.ID, err)
		}
		if err := VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, issued); err == nil {
			t.Errorf("%s: bound, want %s refusal", c.ID, c.Refusal)
		}
	}
	// The result must match the authenticated request as well as the issued policy.
	result, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, records["admin"]))
	if err != nil {
		t.Fatal(err)
	}
	if VerifyManagedScriptResultBindingV1(result, issued.InstanceID, "30000000-0000-4000-8000-000000000003", issued) == nil {
		t.Error("bound to an issued policy for a different authenticated device")
	}
	later := issued
	later.EffectiveRevision++
	if VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, later) == nil {
		t.Error("a late result bound to a newer revision")
	}
	// Both administrator contexts may report their own refusal with no output.
	for _, entry := range issued.Payload.ManagedScripts {
		if entry.Purpose != ManagedScriptV1PurposeAdmin {
			continue
		}
		reason := ManagedScriptResultV1RefusalContainmentUnavailable
		if entry.ExecutionContext == ManagedScriptV2ExecutionContextSignedInUser {
			reason = ManagedScriptResultV1RefusalNotAuthorised
		}
		record := managedScriptResultsV1(t, issued)["refused"]
		record["scriptId"], record["scriptRevision"] = entry.ScriptID, entry.ScriptRevision
		record["outcome"] = map[string]any{"kind": ManagedScriptResultV1OutcomeRefused, "reason": reason}
		refusal, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record))
		if err != nil || VerifyManagedScriptResultBindingV1(refusal, issued.InstanceID, issued.DeviceID, issued) != nil {
			t.Errorf("%s refusal for %s did not bind: %v", reason, entry.ExecutionContext, err)
		}
		record["executionContext"] = ManagedScriptV1ExecutionContextDaemonNonRoot
		if _, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record)); err == nil {
			t.Error("a result selected an execution context")
		}
	}
}

func TestProjectManagedScriptAttributeObservationV1(t *testing.T) {
	_, issued := managedScriptPolicyV6(t)
	records := managedScriptResultsV1(t, issued)
	definition := CustomAttributeDefinitionV1{DefinitionID: "20000000-0000-4000-8000-000000000001", ValueType: "boolean"}
	project := func(record map[string]any, policy EffectivePolicyBundleV6, def CustomAttributeDefinitionV1) (ManagedScriptAttributeObservationV1, error) {
		result, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record))
		if err != nil {
			t.Fatalf("invalid observation fixture: %v", err)
		}
		return ProjectManagedScriptAttributeObservationV1(result, issued.InstanceID, issued.DeviceID, policy, def)
	}
	for _, c := range []struct {
		fixture, value, failure string
		startedAt               uint64
	}{
		{"attribute", "false", "", 1800000002},
		{"attribute-timeout", "", "timed-out", 1800001002},
		{"attribute-truncated", "", "truncated", 1800002002},
		{"attribute-unparseable", "", "unparseable", 1800003002},
	} {
		got, err := project(records[c.fixture], issued, definition)
		if err != nil || got.DefinitionID != definition.DefinitionID || got.ValueType != definition.ValueType ||
			got.ScriptRevision != 2 || got.StartedAt != c.startedAt || string(got.Value) != c.value || got.Failure != c.failure ||
			(c.value == "" && got.Value != nil) {
			t.Fatalf("%s: wrong projection: %#v, %v", c.fixture, got, err)
		}
	}

	// A complete legacy result can omit the projection. It is not permission
	// to reinterpret stdout as a value or retain the previous value as current.
	legacy := managedScriptResultsV1(t, issued)["attribute"]
	delete(legacy, "attribute")
	if got, err := project(legacy, issued, definition); err != nil || got.Value != nil || got.Failure != "output-unavailable" {
		t.Fatalf("omitted projection: %#v, %v", got, err)
	}
	refusal := maps.Clone(records["attribute-timeout"])
	refusal["outcome"] = map[string]any{"kind": "refused", "reason": "containment-unavailable"}
	refusal["stdout"], refusal["stderr"] = nil, nil
	if got, err := project(refusal, issued, definition); err != nil || got.Value != nil || got.Failure != "refused-containment-unavailable" {
		t.Fatalf("refusal projection: %#v, %v", got, err)
	}
	failure := maps.Clone(records["attribute-truncated"])
	failure["outcome"] = map[string]any{"kind": "exited", "exitCode": 1}
	if got, err := project(failure, issued, definition); err != nil || got.Value != nil || got.Failure != "exited-nonzero" {
		t.Fatalf("exit failure must take precedence over truncation: %#v, %v", got, err)
	}
	next := issued
	next.EffectiveRevision++
	changed := definition
	changed.ValueType = "string"
	for _, c := range []struct {
		name, fixture string
		policy        EffectivePolicyBundleV6
		definition    CustomAttributeDefinitionV1
	}{
		{"admin", "admin", issued, definition},
		{"late success", "attribute", next, definition},
		{"late failure", "attribute-timeout", next, definition},
		{"failure after definition type changed", "attribute-timeout", issued, changed},
	} {
		if _, err := project(records[c.fixture], c.policy, c.definition); err == nil {
			t.Errorf("%s projected a current observation", c.name)
		}
	}
}

func TestManagedScriptResultV1RefusesSharedInvalidRecords(t *testing.T) {
	var corpus struct {
		Result []struct {
			ID      string           `json:"id"`
			Fixture string           `json:"fixture"`
			Path    []any            `json:"path"`
			Value   *json.RawMessage `json:"value"`
		} `json:"result"`
	}
	readManagedScriptFileV6(t, "vectors/invalid/managed-script-v1.json", &corpus)
	if len(corpus.Result) == 0 {
		t.Fatal("empty invalid result corpus")
	}
	for _, c := range corpus.Result {
		var records managedScriptResultFixturesV1
		readManagedScriptFileV6(t, "vectors/valid/managed-script-result-v1.json", &records)
		record := records[c.Fixture]
		if _, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record)); err != nil {
			t.Fatalf("%s: valid control refused: %v", c.ID, err)
		}
		setManagedScriptPathV6(t, record, c.Path, decodeManagedScriptValueV6(t, c.Value), c.Value == nil)
		if _, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record)); err == nil {
			t.Errorf("%s: accepted", c.ID)
		}
	}
}

// TestManagedScriptWireSpellingsAreRefused applies the shared wire corpus: a
// number spelled 8.0 or 8e0, or a member name written with an escape, is not
// the canonical spelling and must be refused as the Swift and TypeScript
// readers refuse it, although a parsed value or name would be identical.
func TestManagedScriptWireSpellingsAreRefused(t *testing.T) {
	var corpus struct {
		Wire []struct {
			ID      string `json:"id"`
			Target  string `json:"target"`
			Fixture string `json:"fixture"`
			From    string `json:"from"`
			To      string `json:"to"`
		} `json:"wire"`
	}
	readManagedScriptFileV6(t, "vectors/invalid/managed-script-v1.json", &corpus)
	if len(corpus.Wire) == 0 {
		t.Fatal("empty invalid wire corpus")
	}
	vector, issued := managedScriptPolicyV6(t)
	for _, c := range corpus.Wire {
		var control []byte
		var decode func([]byte) error
		switch c.Target {
		case "policy":
			control = marshalManagedScriptJSONV6(t, genericManagedScriptJSONV6(t, vector.Bundle))
			decode = func(raw []byte) error {
				_, err := DecodeEffectivePolicyTransportV6(raw, managedScriptsReaderV6)
				return err
			}
		case "result":
			control = marshalManagedScriptJSONV6(t, managedScriptResultsV1(t, issued)[c.Fixture])
			decode = func(raw []byte) error {
				_, err := DecodeManagedScriptResultV1(raw)
				return err
			}
		default:
			t.Fatalf("%s: unknown target %q", c.ID, c.Target)
		}
		if err := decode(control); err != nil {
			t.Fatalf("%s %s: valid control refused: %v", c.Target, c.ID, err)
		}
		if bytes.Count(control, []byte(c.From)) != 1 {
			t.Fatalf("%s %s: %q is not found exactly once in the control", c.Target, c.ID, c.From)
		}
		if decode(bytes.Replace(control, []byte(c.From), []byte(c.To), 1)) == nil {
			t.Errorf("%s %s: accepted", c.Target, c.ID)
		}
	}
}

func TestManagedScriptResultV1StreamAndIngressBounds(t *testing.T) {
	_, issued := managedScriptPolicyV6(t)
	decode := func(record map[string]any) (ManagedScriptResultV1, error) {
		t.Helper()
		return DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, record))
	}
	// Manifest stream caps apply on decode; the signed per-entry cap applies on binding.
	for _, c := range []struct {
		fixture string
		cap     uint64
	}{{"admin", ManagedScriptV1AdminOutputTextUTF8Bytes}, {"attribute", ManagedScriptV1AttributeOutputTextUTF8Bytes}} {
		var signed uint64
		for _, entry := range issued.Payload.ManagedScripts {
			if entry.ScriptID == managedScriptResultsV1(t, issued)[c.fixture]["scriptId"] {
				signed = entry.RunLimits.OutputBytesPerStream
			}
		}
		for _, stream := range []string{"stdout", "stderr"} {
			record := managedScriptResultsV1(t, issued)[c.fixture]
			delete(record, "attribute")
			record[stream] = map[string]any{"maskedText": fillManagedScriptBytesV1(c.cap), "truncated": true}
			if _, err := decode(record); err != nil {
				t.Errorf("%s %s at manifest cap refused: %v", c.fixture, stream, err)
			}
			record[stream] = map[string]any{"maskedText": fillManagedScriptBytesV1(c.cap) + "x", "truncated": true}
			if _, err := decode(record); err == nil {
				t.Errorf("%s %s over manifest cap accepted", c.fixture, stream)
			}
			record[stream] = map[string]any{"maskedText": fillManagedScriptBytesV1(signed), "truncated": true}
			result, err := decode(record)
			if err != nil || VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, issued) != nil {
				t.Errorf("%s %s at signed cap did not bind: %v", c.fixture, stream, err)
			}
			record[stream] = map[string]any{"maskedText": fillManagedScriptBytesV1(signed) + "x", "truncated": true}
			result, err = decode(record)
			if err != nil || VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, issued) == nil {
				t.Errorf("%s %s over signed cap bound: %v", c.fixture, stream, err)
			}
		}
	}
	for _, c := range []struct {
		fixture string
		ingress uint64
	}{{"admin", ManagedScriptV1AdminResultIngressBytes}, {"attribute", ManagedScriptV1AttributeResultIngressBytes}} {
		raw := marshalManagedScriptJSONV6(t, managedScriptResultsV1(t, issued)[c.fixture])
		exact := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), int(c.ingress)-len(raw))...)
		if _, err := DecodeManagedScriptResultV1(exact); err != nil {
			t.Errorf("%s at ingress budget refused: %v", c.fixture, err)
		}
		if _, err := DecodeManagedScriptResultV1(append(exact, ' ')); err == nil {
			t.Errorf("%s over ingress budget accepted", c.fixture)
		}
	}
}

func TestManagedScriptResultV1OutcomeForms(t *testing.T) {
	_, issued := managedScriptPolicyV6(t)
	for _, c := range []struct {
		name   string
		accept bool
		set    func(map[string]any)
	}{
		{"duration at maximum", true, func(r map[string]any) { r["durationMilliseconds"] = ManagedScriptV1DurationMillisecondsMaximum }},
		{"duration over maximum", false, func(r map[string]any) { r["durationMilliseconds"] = ManagedScriptV1DurationMillisecondsMaximum + 1 }},
		{"exit code at maximum", true, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "exited", "exitCode": ManagedScriptV1ExitCodeMaximum}
		}},
		{"exit code over maximum", false, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "exited", "exitCode": ManagedScriptV1ExitCodeMaximum + 1}
		}},
		{"signal at minimum", true, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "signalled", "signal": ManagedScriptV1SignalMinimum}
		}},
		{"signal at maximum", true, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "signalled", "signal": ManagedScriptV1SignalMaximum}
		}},
		{"signal under minimum", false, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "signalled", "signal": ManagedScriptV1SignalMinimum - 1}
		}},
		{"signal over maximum", false, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "signalled", "signal": ManagedScriptV1SignalMaximum + 1}
		}},
		{"timed out", true, func(r map[string]any) { r["outcome"] = map[string]any{"kind": "timed-out"} }},
		{"empty reason on an exit", false, func(r map[string]any) { r["outcome"] = map[string]any{"kind": "exited", "exitCode": 0, "reason": ""} }},
		{"exit code on a signal", false, func(r map[string]any) { r["outcome"] = map[string]any{"kind": "signalled", "signal": 9, "exitCode": 0} }},
		{"fractional exit code", false, func(r map[string]any) {
			r["outcome"] = map[string]any{"kind": "exited", "exitCode": json.Number("0.0")}
		}},
		{"output unavailable with streams", false, func(r map[string]any) { r["outcome"] = map[string]any{"kind": "output-unavailable"} }},
		{"missing stream", false, func(r map[string]any) { r["stderr"] = nil }},
		{"attribute on an administrator result", false, func(r map[string]any) { r["attribute"] = map[string]any{"unavailableReason": "unparseable"} }},
		{"differently cased member", false, func(r map[string]any) { r["RunId"] = r["runId"]; delete(r, "runId") }},
	} {
		candidate := managedScriptResultsV1(t, issued)["admin"]
		c.set(candidate)
		if _, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, candidate)); (err == nil) != c.accept {
			t.Errorf("%s: accept=%v, got %v", c.name, c.accept, err)
		}
	}
}

func TestManagedScriptResultV1AttributeValues(t *testing.T) {
	_, issued := managedScriptPolicyV6(t)
	stringIssued := issued
	stringIssued.Payload.ManagedScripts = cloneManagedScriptsV2(issued.Payload.ManagedScripts)
	stringIssued.Payload.ManagedScripts[1].Attribute.ValueType = ManagedScriptV1AttributeValueTypeString
	for _, c := range []struct {
		name, valueType string
		value           any
		accept          bool
	}{
		{"boolean", "boolean", true, true},
		{"boolean as text", "boolean", "true", false},
		{"null value", "boolean", nil, false},
		{"integer minimum", "integer", json.Number("-9007199254740991"), true},
		{"integer maximum", "integer", json.Number("9007199254740991"), true},
		{"integer under minimum", "integer", json.Number("-9007199254740992"), false},
		{"integer over maximum", "integer", json.Number("9007199254740992"), false},
		{"integer fraction", "integer", json.Number("1.0"), false},
		{"integer exponent", "integer", json.Number("1e3"), false},
		{"negative zero", "integer", json.Number("-0"), false},
		{"date-time", "date-time", "2026-12-12T00:00:00Z", true},
		{"date-time with offset", "date-time", "2026-12-12T00:00:00+00:00", false},
		{"date-time out of range", "date-time", "2026-99-99T99:99:99Z", false},
		{"date-time impossible day", "date-time", "2026-02-30T00:00:00Z", false},
		{"date-time leap day", "date-time", "2028-02-29T23:59:59Z", true},
		{"string at byte limit", "string", fillManagedScriptBytesV1(ManagedScriptV1AttributeStringUTF8Bytes), true},
		{"string over byte limit", "string", fillManagedScriptBytesV1(ManagedScriptV1AttributeStringUTF8Bytes) + "x", false},
		{"string with tab and newline", "string", "a\tb\nc", true},
		{"string with control character", "string", "a\x01b", false},
		{"string with replacement character", "string", "a\xef\xbf\xbdb", false},
		{"string with C1 control", "string", "a\xc2\x85b", false},
		{"object value", "string", map[string]any{"body": "inert fixture"}, false},
	} {
		candidate := managedScriptResultsV1(t, issued)["attribute"]
		candidate["attribute"] = map[string]any{"definitionId": "20000000-0000-4000-8000-000000000001", "valueType": c.valueType, "value": c.value}
		result, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, candidate))
		if (err == nil) != c.accept {
			t.Errorf("%s: accept=%v, got %v", c.name, c.accept, err)
			continue
		}
		if err == nil && c.valueType == "string" && VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, stringIssued) != nil {
			t.Errorf("%s: did not bind to a string attribute", c.name)
		}
	}
	unavailable := managedScriptResultsV1(t, issued)["attribute"]
	unavailable["attribute"] = map[string]any{"unavailableReason": "dropped-for-size"}
	if result, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, unavailable)); err != nil || VerifyManagedScriptResultBindingV1(result, issued.InstanceID, issued.DeviceID, issued) != nil {
		t.Error("an unavailable attribute reason did not bind", err)
	}
	unavailable["attribute"] = map[string]any{"unavailableReason": "dropped-for-size", "definitionId": ""}
	if _, err := DecodeManagedScriptResultV1(marshalManagedScriptJSONV6(t, unavailable)); err == nil {
		t.Error("an unavailable reason carried a value member")
	}
}

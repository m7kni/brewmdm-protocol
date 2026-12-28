package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

type ubuntuUpdateText struct {
	Limit, Unit, Prefix string
	Plus                int
}

type ubuntuUpdateCount struct {
	Limit string
	Plus  int
}

type ubuntuSecurityUpdateVectors struct {
	Trust   UbuntuSecurityUpdateTrustV1
	Valid   map[string]json.RawMessage
	Members []struct {
		ID                      string
		Seed                    string
		Path                    []any
		Value                   json.RawMessage
		Text                    *ubuntuUpdateText
		Number                  *ubuntuUpdateCount
		PlanPackages            *ubuntuUpdateCount
		StatusUpdates           *ubuntuUpdateCount
		StatusRequiredUpgrades  *ubuntuUpdateCount
		ResultPackages          *ubuntuUpdateCount
		ResultPackagesWorstCase *ubuntuUpdateCount
		Accept                  bool
	}
	Raw   []struct{ ID, Seed, Raw string }
	Sized []struct {
		ID, Seed, Limit string
		Plus            int
		Accept          bool
	}
	Envelopes []struct {
		ID            string
		Refusal       *string
		RequestDigest string
		PublicKey     string
		Now           uint64
		Payload       string
		Signature     string
		Fill          *struct {
			Marker, Unit, Limit string
			Count, Plus         int
		}
		Pad  *ubuntuUpdateCount
		Edit *struct{ Find, Replace string }
	}
}

func readUbuntuSecurityUpdateVectors(t *testing.T) (ubuntuSecurityUpdateVectors, map[string]int) {
	t.Helper()
	var vectors ubuntuSecurityUpdateVectors
	limits := map[string]int{}
	for path, target := range map[string]any{
		"../../vectors/ubuntu-security-update-v1.json":       &vectors,
		"../../schema/ubuntu-security-update-limits.v1.json": &limits,
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, target); err != nil {
			t.Fatal(err)
		}
	}
	return vectors, limits
}

func decodeUbuntuSecurityUpdateSeed(seed string, raw []byte) (any, error) {
	switch {
	case seed == "requestPayload":
		return DecodeUbuntuSecurityUpdatePayloadV1(raw)
	case strings.HasPrefix(seed, "status"):
		return DecodeUbuntuSecurityUpdateStatusV1(raw)
	default:
		return DecodeUbuntuSecurityUpdateResultV1(raw)
	}
}

func setUbuntuUpdateMember(t *testing.T, node any, path []any, value json.RawMessage) any {
	t.Helper()
	if len(path) == 0 {
		return value
	}
	switch key := path[0].(type) {
	case string:
		object := node.(map[string]any)
		if len(path) == 1 && value == nil {
			delete(object, key)
		} else {
			object[key] = setUbuntuUpdateMember(t, object[key], path[1:], value)
		}
		return object
	case float64:
		array := node.([]any)
		array[int(key)] = setUbuntuUpdateMember(t, array[int(key)], path[1:], value)
		return array
	}
	t.Fatal("unknown path member")
	return nil
}

func TestUbuntuSecurityUpdateVectors(t *testing.T) {
	vectors, limits := readUbuntuSecurityUpdateVectors(t)
	parse := func(raw []byte) (node any) {
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if err := decoder.Decode(&node); err != nil {
			t.Fatal(err)
		}
		return node
	}
	encode := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for seed, raw := range vectors.Valid {
		if _, err := decodeUbuntuSecurityUpdateSeed(seed, raw); err != nil {
			t.Fatalf("valid %s: %v", seed, err)
		}
	}
	for _, test := range vectors.Members {
		t.Run(test.ID, func(t *testing.T) {
			value := test.Value
			switch {
			case test.Text != nil:
				value = encode(test.Text.Prefix + strings.Repeat(test.Text.Unit, limits[test.Text.Limit]+test.Text.Plus-len(test.Text.Prefix)))
			case test.Number != nil:
				value = encode(limits[test.Number.Limit] + test.Number.Plus)
			case test.PlanPackages != nil:
				var rows []any
				count := limits[test.PlanPackages.Limit] + test.PlanPackages.Plus
				for i := range count {
					row := parse(vectors.Valid[test.Seed]).(map[string]any)["packages"].([]any)[0].(map[string]any)
					row["name"] = fmt.Sprintf("pkg-%04d", i)
					row["architecture"] = "amd64"
					rows = append(rows, row)
				}
				value = encode(rows)
			case test.StatusUpdates != nil:
				var rows []any
				count := limits[test.StatusUpdates.Limit] + test.StatusUpdates.Plus
				for i := range count {
					row := parse(vectors.Valid[test.Seed]).(map[string]any)["assessment"].(map[string]any)["updates"].([]any)[2].(map[string]any)
					row["name"] = fmt.Sprintf("pkg-%04d", i)
					row["architecture"] = "amd64"
					row["requiredUpgrades"] = []any{}
					rows = append(rows, row)
				}
				value = encode(rows)
			case test.StatusRequiredUpgrades != nil:
				count := limits[test.StatusRequiredUpgrades.Limit] + test.StatusRequiredUpgrades.Plus
				refs := make([]any, 0, count)
				deps := make([]any, 0, count)
				for i := range count {
					name := fmt.Sprintf("dep-%04d", i)
					row := parse(vectors.Valid[test.Seed]).(map[string]any)["assessment"].(map[string]any)["updates"].([]any)[2].(map[string]any)
					row["name"] = name
					row["architecture"] = "amd64"
					row["requiredUpgrades"] = []any{}
					deps = append(deps, row)
					refs = append(refs, map[string]any{"name": name, "architecture": "amd64"})
				}
				root := parse(vectors.Valid[test.Seed]).(map[string]any)["assessment"].(map[string]any)["updates"].([]any)[2].(map[string]any)
				root["name"] = "aaa-root"
				root["architecture"] = "amd64"
				root["requiredUpgrades"] = refs
				value = encode(append([]any{root}, deps...))
			case test.ResultPackages != nil:
				var rows []any
				count := limits[test.ResultPackages.Limit] + test.ResultPackages.Plus
				for i := range count {
					row := parse(vectors.Valid[test.Seed]).(map[string]any)["packages"].([]any)[0].(map[string]any)
					row["name"] = fmt.Sprintf("pkg-%04d", i)
					row["architecture"] = "amd64"
					rows = append(rows, row)
				}
				value = encode(rows)
			case test.ResultPackagesWorstCase != nil:
				var rows []any
				count := limits[test.ResultPackagesWorstCase.Limit] + test.ResultPackagesWorstCase.Plus
				arch := strings.Repeat("a", limits["packageArchitectureUtf8Bytes"])
				installed := strings.Repeat("1", limits["packageVersionUtf8Bytes"])
				candidate := strings.Repeat("2", limits["packageVersionUtf8Bytes"])
				namePad := strings.Repeat("a", limits["packageNameUtf8Bytes"]-9)
				for i := range count {
					row := parse(vectors.Valid[test.Seed]).(map[string]any)["packages"].([]any)[0].(map[string]any)
					row["name"] = fmt.Sprintf("pkg-%04d-%s", i, namePad)
					row["architecture"] = arch
					row["expectedInstalled"] = installed
					row["expectedCandidate"] = candidate
					row["observedBefore"] = installed
					row["observedAfter"] = candidate
					row["status"] = "upgraded"
					rows = append(rows, row)
				}
				value = encode(rows)
			}
			raw := encode(setUbuntuUpdateMember(t, parse(vectors.Valid[test.Seed]), test.Path, value))
			_, err := decodeUbuntuSecurityUpdateSeed(test.Seed, raw)
			if (err == nil) != test.Accept {
				t.Fatalf("accepted = %t, want %t (err=%v)", err == nil, test.Accept, err)
			}
			if err != nil {
				var refusal *UbuntuSecurityUpdateRefusalV1
				if !errors.As(err, &refusal) || refusal.Code != UbuntuSecurityUpdateV1RefusalReasonMalformed || !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("unexpected error: %v", err)
				}
			}
		})
	}
	for _, test := range vectors.Raw {
		t.Run(test.ID, func(t *testing.T) {
			if _, err := decodeUbuntuSecurityUpdateSeed(test.Seed, []byte(test.Raw)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, test := range vectors.Sized {
		t.Run(test.ID, func(t *testing.T) {
			raw := encode(vectors.Valid[test.Seed])
			raw = append(raw, strings.Repeat(" ", limits[test.Limit]+test.Plus-len(raw))...)
			if _, err := decodeUbuntuSecurityUpdateSeed(test.Seed, raw); (err == nil) != test.Accept {
				t.Fatalf("accepted = %t, want %t", err == nil, test.Accept)
			}
		})
	}
	for _, test := range vectors.Envelopes {
		t.Run(test.ID, func(t *testing.T) {
			payload := test.Payload
			if test.Fill != nil {
				count := test.Fill.Count
				if test.Fill.Limit != "" {
					count += limits[test.Fill.Limit] + test.Fill.Plus
				}
				payload = strings.ReplaceAll(payload, test.Fill.Marker, strings.Repeat(test.Fill.Unit, count))
			}
			raw := string(encode(UbuntuSecurityUpdateEnvelopeV1{
				SchemaVersion: 1,
				Payload:       encodeBase64URL([]byte(payload)),
				Signature:     test.Signature,
			}))
			if test.Edit != nil {
				raw = strings.Replace(raw, test.Edit.Find, test.Edit.Replace, 1)
			}
			if test.Pad != nil {
				raw += strings.Repeat(" ", limits[test.Pad.Limit]+test.Pad.Plus-len(raw))
			}
			trust := vectors.Trust
			if test.PublicKey != "" {
				trust.PublicKey = test.PublicKey
			}
			value, err := AuthenticateUbuntuSecurityUpdateV1([]byte(raw), trust, test.Now)
			var refusal *UbuntuSecurityUpdateRefusalV1
			switch {
			case test.Refusal == nil:
				if err != nil || value.Payload.InstanceID != vectors.Trust.InstanceID {
					t.Fatalf("refused: %v", err)
				}
				if value.RequestDigest != test.RequestDigest {
					t.Fatalf("request digest = %s, want %s", value.RequestDigest, test.RequestDigest)
				}
			case !errors.As(err, &refusal) || refusal.Code != *test.Refusal || !errors.Is(err, ErrInvalidProtocol):
				t.Fatalf("got %v, want %s", err, *test.Refusal)
			}
		})
	}
}

func TestUbuntuSecurityUpdateRefusesInvalidUTF8(t *testing.T) {
	vectors, _ := readUbuntuSecurityUpdateVectors(t)
	raw := strings.Replace(string(vectors.Valid["statusComplete"]), "1.4.0", "\xff", 1)
	if _, err := DecodeUbuntuSecurityUpdateStatusV1([]byte(raw)); err == nil {
		t.Fatal("accepted invalid UTF-8")
	}
}

func TestUbuntuSecurityUpdateIntegersUseTheirOwnLimit(t *testing.T) {
	_, limits := readUbuntuSecurityUpdateVectors(t)
	maximum := uint64(limits["maximumInteger"]) // #nosec G115 -- positive limit.
	if !ubuntuSecurityUpdateIntegers(0, maximum) || ubuntuSecurityUpdateIntegers(0, maximum+1) {
		t.Fatalf("the bound is not %d", maximum)
	}
	source, err := os.ReadFile("ubuntu_security_update.go")
	if err != nil {
		t.Fatal(err)
	}
	if found := regexp.MustCompile(`\b(safe|allSafe|ScriptWorkV1)\b`).Find(source); found != nil {
		t.Fatalf("ubuntu_security_update.go references unrelated bound %s", found)
	}
}

func TestUbuntuSecurityUpdateDepthAndNodeLimits(t *testing.T) {
	_, limits := readUbuntuSecurityUpdateVectors(t)
	zeros := func(count int) []byte { return []byte("[" + strings.Repeat("0,", count-1) + "0]") }
	nested := func(depth int) []byte { return []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth)) }
	var flat []uint64
	if err := decodeUbuntuSecurityUpdate(zeros(limits["aggregateJsonNodes"]-1), UbuntuSecurityUpdateV1StatusBytes, &flat); err != nil {
		t.Fatalf("at the node limit: %v", err)
	}
	if err := decodeUbuntuSecurityUpdate(zeros(limits["aggregateJsonNodes"]), UbuntuSecurityUpdateV1StatusBytes, &flat); err == nil {
		t.Fatal("accepted one node past the limit")
	}
	var deep [][][][][][][]uint64
	if err := decodeUbuntuSecurityUpdate(nested(limits["nestingDepth"]), UbuntuSecurityUpdateV1StatusBytes, &deep); err != nil {
		t.Fatalf("at the depth limit: %v", err)
	}
	if err := decodeUbuntuSecurityUpdate(nested(limits["nestingDepth"]+1), UbuntuSecurityUpdateV1StatusBytes, &deep); err == nil {
		t.Fatal("accepted one level past the limit")
	}
}

func TestUbuntuSecurityUpdateDeviceKeyDigestCoversTheWholePoint(t *testing.T) {
	digest, err := UbuntuSecurityUpdateDeviceKeySHA256V1("BKiC5p5cb_f0XLj_GhJGjpKJ9vqSwh4BDkGUrMnPw9OcTSRdt47TtO_LJoywqcEtDpquf0fwa5scw4SJLDjQ3wA")
	if err != nil || digest != "qpHwpy6hfk-OjB42SN5X7W0_uYCF57hOFkc7aaNkxEs" {
		t.Fatalf("digest = %q, %v", digest, err)
	}
	if _, err := UbuntuSecurityUpdateDeviceKeySHA256V1("AAAA"); err == nil {
		t.Fatal("digested a value that is not a public key")
	}
}

func TestUbuntuSecurityUpdateEncodingAndFraming(t *testing.T) {
	vectors, _ := readUbuntuSecurityUpdateVectors(t)
	payload, err := DecodeUbuntuSecurityUpdatePayloadV1(vectors.Valid["requestPayload"])
	if err != nil {
		t.Fatal(err)
	}
	rawPayload, err := EncodeUbuntuSecurityUpdatePayloadV1(payload)
	if err != nil {
		t.Fatal(err)
	}
	againPayload, err := DecodeUbuntuSecurityUpdatePayloadV1(rawPayload)
	if err != nil || !reflect.DeepEqual(againPayload, payload) {
		t.Fatalf("payload did not round trip: %v", err)
	}
	payload.Packages = nil
	if _, err := EncodeUbuntuSecurityUpdatePayloadV1(payload); err == nil {
		t.Fatal("encoded nil packages")
	}

	status, err := DecodeUbuntuSecurityUpdateStatusV1(vectors.Valid["statusStale"])
	if err != nil {
		t.Fatal(err)
	}
	rawStatus, err := EncodeUbuntuSecurityUpdateStatusV1(status)
	if err != nil || !strings.Contains(string(rawStatus), `"rebootRequired":null`) {
		t.Fatalf("status did not preserve explicit null rebootRequired: %s (%v)", rawStatus, err)
	}
	againStatus, err := DecodeUbuntuSecurityUpdateStatusV1(rawStatus)
	if err != nil || !reflect.DeepEqual(againStatus, status) {
		t.Fatalf("status did not round trip: %v", err)
	}

	result, err := DecodeUbuntuSecurityUpdateResultV1(vectors.Valid["resultRefused"])
	if err != nil {
		t.Fatal(err)
	}
	rawResult, err := EncodeUbuntuSecurityUpdateResultV1(result)
	if err != nil || !strings.Contains(string(rawResult), `"observedBefore":null`) {
		t.Fatalf("result did not preserve explicit null fields: %s (%v)", rawResult, err)
	}
	againResult, err := DecodeUbuntuSecurityUpdateResultV1(rawResult)
	if err != nil || !reflect.DeepEqual(againResult, result) {
		t.Fatalf("result did not round trip: %v", err)
	}

	frameOverhead := uint64(8 + len(UbuntuSecurityUpdateV1SignatureDomain))
	for size, accept := range map[uint64]bool{
		0:                                      false,
		65536:                                  true,
		UbuntuSecurityUpdateV1PayloadBytes:     true,
		UbuntuSecurityUpdateV1PayloadBytes + 1: false,
	} {
		framed, signErr := BuildUbuntuSecurityUpdateSignedBytesV1(make([]byte, size))
		if (signErr == nil) != accept {
			t.Fatalf("BuildUbuntuSecurityUpdateSignedBytesV1(%d): err=%v, want accept=%t", size, signErr, accept)
		}
		if accept && uint64(len(framed)) != size+frameOverhead {
			t.Fatalf("framed len = %d, want %d", len(framed), size+frameOverhead)
		}
	}
	// Envelope size enforces envelopeBytes (524288) on top of payloadBytes.
	if _, err := EncodeUbuntuSecurityUpdateEnvelopeV1(rawPayload, vectors.Envelopes[0].Signature); err != nil {
		t.Fatalf("EncodeUbuntuSecurityUpdateEnvelopeV1 failed on valid payload: %v", err)
	}
	if _, err := EncodeUbuntuSecurityUpdateEnvelopeV1(make([]byte, UbuntuSecurityUpdateV1PayloadBytes), vectors.Envelopes[0].Signature); err == nil {
		t.Fatal("EncodeUbuntuSecurityUpdateEnvelopeV1 accepted an envelope exceeding envelopeBytes")
	}
}

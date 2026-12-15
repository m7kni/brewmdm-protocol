package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const effectivePolicyDomainV2 = "brewmdm.effective-policy"

var (
	identityPattern              = regexp.MustCompile(effectivePolicyPackageIdentityPattern)
	spdxLicencePattern           = regexp.MustCompile(effectivePolicySpdxLicenceIdentifierPattern)
	tapIdentityPattern           = regexp.MustCompile(effectivePolicyTapIdentityPattern)
	administratorEmailPattern    = regexp.MustCompile(effectivePolicyAdministratorContactEmailPattern)
	upgradeSafetyBlockerPattern  = regexp.MustCompile(effectivePolicyUpgradeSafetyBlockingProcessIdentifierPattern)
	upgradeSafetyTimeZonePattern = regexp.MustCompile(effectivePolicyUpgradeSafetyTimeZonePattern)
)

type EffectivePolicySignedEnvelopeV2 struct {
	InstanceID             string
	DeviceID               string
	BaselineRevision       uint64
	EffectiveRevision      uint64
	SigningKeyEpoch        uint64
	IssuedAt               uint64
	CanonicalPayloadSHA256 string
	CanonicalPayloadLength uint64
}

func DecodeEffectivePolicyTransportV2(raw []byte) (EffectivePolicyBundleV2, error) {
	var value EffectivePolicyBundleV2
	if err := decodeStrictJSON(raw, &value); err != nil || !validBundle(value) {
		return EffectivePolicyBundleV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeEffectivePolicyPayloadV2(raw []byte) (EffectivePolicyPayloadV2, error) {
	var value EffectivePolicyPayloadV2
	if err := decodeStrictJSON(raw, &value); err != nil || !validPayload(value) {
		return EffectivePolicyPayloadV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func decodeStrictJSON(raw []byte, value any) error {
	if uint64(len(raw)) > effectivePolicyOuterIngressBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) {
		return ErrInvalidProtocol
	}
	preflight := jsonPreflight{raw: raw, plainMemberNames: true, canonicalUnsignedNumbers: true}
	if err := preflight.run(); err != nil {
		return ErrInvalidProtocol
	}
	if err := requireJSONShape(raw, value); err != nil {
		return ErrInvalidProtocol
	}
	generic := json.NewDecoder(bytes.NewReader(raw))
	generic.UseNumber()
	var untyped any
	if err := generic.Decode(&untyped); err != nil {
		return ErrInvalidProtocol
	}
	var trailing any
	if err := generic.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidProtocol
	}
	normalized, err := normalizeJSONIntegers(untyped)
	if err != nil {
		return ErrInvalidProtocol
	}
	normalizedRaw, err := json.Marshal(normalized)
	if err != nil {
		return ErrInvalidProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(normalizedRaw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(value); err != nil {
		return ErrInvalidProtocol
	}
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrInvalidProtocol
	}
	return nil
}

func normalizeJSONIntegers(value any) (any, error) {
	switch value := value.(type) {
	case json.Number:
		return normalizeJSONInteger(value.String())
	case []any:
		for index := range value {
			normalized, err := normalizeJSONIntegers(value[index])
			if err != nil {
				return nil, err
			}
			value[index] = normalized
		}
		return value, nil
	case map[string]any:
		for key := range value {
			normalized, err := normalizeJSONIntegers(value[key])
			if err != nil {
				return nil, err
			}
			value[key] = normalized
		}
		return value, nil
	default:
		return value, nil
	}
}

func normalizeJSONInteger(value string) (uint64, error) {
	negative := strings.HasPrefix(value, "-")
	if negative {
		value = value[1:]
	}
	exponent := int64(0)
	if index := strings.IndexAny(value, "eE"); index >= 0 {
		parsed, err := strconv.ParseInt(value[index+1:], 10, 64)
		if err != nil {
			return 0, ErrInvalidProtocol
		}
		exponent = parsed
		value = value[:index]
	}
	fractionDigits := int64(0)
	if index := strings.IndexByte(value, '.'); index >= 0 {
		fractionDigits = int64(len(value) - index - 1)
		value = value[:index] + value[index+1:]
	}
	digits := strings.TrimLeft(value, "0")
	if digits == "" {
		return 0, nil
	}
	if negative {
		return 0, ErrInvalidProtocol
	}
	integer := new(big.Int)
	if _, ok := integer.SetString(digits, 10); !ok {
		return 0, ErrInvalidProtocol
	}
	if exponent < -int64(len(digits))-fractionDigits {
		return 0, ErrInvalidProtocol
	}
	scale := exponent - fractionDigits
	if scale >= 0 {
		if scale > int64(len(strconv.FormatUint(effectivePolicyMaximumSafeInteger, 10))) {
			return 0, ErrInvalidProtocol
		}
		integer.Mul(integer, new(big.Int).Exp(big.NewInt(10), big.NewInt(scale), nil))
	} else {
		if -scale > int64(len(digits)) {
			return 0, ErrInvalidProtocol
		}
		divisor := new(big.Int).Exp(big.NewInt(10), big.NewInt(-scale), nil)
		remainder := new(big.Int)
		integer.QuoRem(integer, divisor, remainder)
		if remainder.Sign() != 0 {
			return 0, ErrInvalidProtocol
		}
	}
	if integer.Sign() < 0 || integer.BitLen() > 64 || integer.Uint64() > effectivePolicyMaximumSafeInteger {
		return 0, ErrInvalidProtocol
	}
	return integer.Uint64(), nil
}

func requireJSONShape(raw []byte, target any) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil {
		return ErrInvalidProtocol
	}
	switch target.(type) {
	case *EffectivePolicyBundleV2:
		if !exactRawKeys(object, "schemaId", "protocolVersion", "instanceId", "deviceId", "baselineRevision", "effectiveRevision", "signingKeyEpoch", "issuedAt", "payload", "canonicalPayloadSha256", "canonicalPayloadLength", "signatures") {
			return ErrInvalidProtocol
		}
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(object["payload"], &payload); err != nil || !validPayloadRawKeys(payload) {
			return ErrInvalidProtocol
		}
		for _, name := range []string{"formulae", "casks"} {
			var section map[string]json.RawMessage
			if err := json.Unmarshal(payload[name], &section); err != nil || !exactRawKeys(section, "admission", "allowed", "required", "prohibited") {
				return ErrInvalidProtocol
			}
		}
		if err := validAdministratorContactRawKeys(payload); err != nil {
			return err
		}
		if err := validUpgradeSafetyRawKeys(payload); err != nil {
			return err
		}
		var signatures []json.RawMessage
		if err := json.Unmarshal(object["signatures"], &signatures); err != nil {
			return ErrInvalidProtocol
		}
		for _, rawSignature := range signatures {
			var signature map[string]json.RawMessage
			if err := json.Unmarshal(rawSignature, &signature); err != nil || !exactRawKeys(signature, "epoch", "signature") {
				return ErrInvalidProtocol
			}
		}
	case *EffectivePolicyBundleV3:
		var payload map[string]json.RawMessage
		if err := json.Unmarshal(object["payload"], &payload); err != nil {
			return ErrInvalidProtocol
		}
		// Omission is signed absence. Reject explicit null before the typed
		// pointer decode can collapse it to omission, including folded aliases.
		for key, assignment := range payload {
			if strings.EqualFold(key, "versionLockAssignment") &&
				(key != "versionLockAssignment" || bytes.Equal(assignment, []byte("null"))) {
				return ErrInvalidProtocol
			}
		}
	case *EffectivePolicyPayloadV2:
		if !validPayloadRawKeys(object) {
			return ErrInvalidProtocol
		}
		for _, name := range []string{"formulae", "casks"} {
			var section map[string]json.RawMessage
			if err := json.Unmarshal(object[name], &section); err != nil || !exactRawKeys(section, "admission", "allowed", "required", "prohibited") {
				return ErrInvalidProtocol
			}
		}
		if err := validAdministratorContactRawKeys(object); err != nil {
			return err
		}
		if err := validUpgradeSafetyRawKeys(object); err != nil {
			return err
		}
	case *PolicyTrustBootstrapV2:
		if !exactRawKeys(object, "schemaId", "protocolVersion", "instanceId", "deviceId", "deviceKeyFingerprint", "deviceAuthorityVersion", "canonicalOrigin", "policyKeyEpoch", "policyRootPublicKey", "policyRootFingerprint", "signature") {
			return ErrInvalidProtocol
		}
	case *PolicyTrustTransitionV2:
		if !exactRawKeys(object, "schemaId", "protocolVersion", "instanceId", "currentKeyEpoch", "currentKeyFingerprint", "nextKeyEpoch", "nextPolicyRootPublicKey", "nextKeyFingerprint", "schemaRevision", "rootSignature", "newKeyProof") {
			return ErrInvalidProtocol
		}
	}
	return nil
}
func validPayloadRawKeys(object map[string]json.RawMessage) bool {
	for _, required := range []string{"schemaRevision", "formulae", "casks"} {
		if _, ok := object[required]; !ok {
			return false
		}
	}
	for key := range object {
		switch key {
		case "schemaRevision", "formulae", "casks", "forbiddenLicences", "forbiddenPackages", "allowedTaps", "administratorContact", "upgradeSafety":
		default:
			return false
		}
	}
	return true
}
func validUpgradeSafetyRawKeys(payload map[string]json.RawMessage) error {
	raw, ok := payload["upgradeSafety"]
	if !ok {
		return nil
	}
	var value map[string]json.RawMessage
	if json.Unmarshal(raw, &value) != nil || !exactRawKeys(value, "quietHours", "packages") {
		return ErrInvalidProtocol
	}
	var quiet map[string]json.RawMessage
	if json.Unmarshal(value["quietHours"], &quiet) != nil || !exactRawKeys(quiet, "startMinute", "endMinute", "timeZone") {
		return ErrInvalidProtocol
	}
	var packages []json.RawMessage
	if bytes.Equal(bytes.TrimSpace(value["packages"]), []byte("null")) || json.Unmarshal(value["packages"], &packages) != nil {
		return ErrInvalidProtocol
	}
	for _, rawPackage := range packages {
		var entry map[string]json.RawMessage
		if json.Unmarshal(rawPackage, &entry) != nil || !exactRawKeys(entry, "package", "targetVersion", "upgradeRequirementId", "deadlineAt", "blockingBehavior", "blockingProcesses") {
			return ErrInvalidProtocol
		}
		var pkg map[string]json.RawMessage
		if json.Unmarshal(entry["package"], &pkg) != nil || !exactRawKeys(pkg, "kind", "identity") {
			return ErrInvalidProtocol
		}
		var processes []json.RawMessage
		if bytes.Equal(bytes.TrimSpace(entry["blockingProcesses"]), []byte("null")) || json.Unmarshal(entry["blockingProcesses"], &processes) != nil {
			return ErrInvalidProtocol
		}
		for _, rawProcess := range processes {
			var process map[string]json.RawMessage
			if json.Unmarshal(rawProcess, &process) != nil || !exactRawKeys(process, "kind", "value") {
				return ErrInvalidProtocol
			}
		}
	}
	return nil
}
func validAdministratorContactRawKeys(payload map[string]json.RawMessage) error {
	raw, ok := payload["administratorContact"]
	if !ok {
		return nil
	}
	var contact map[string]json.RawMessage
	if err := json.Unmarshal(raw, &contact); err != nil || !exactRawKeys(contact, "email") {
		return ErrInvalidProtocol
	}
	return nil
}
func exactRawKeys(object map[string]json.RawMessage, expected ...string) bool {
	if len(object) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, ok := object[key]; !ok {
			return false
		}
	}
	return true
}

func CanonicalizeEffectivePolicyPayloadV2(payload EffectivePolicyPayloadV2) ([]byte, error) {
	if !validPayload(payload) {
		return nil, ErrInvalidProtocol
	}
	fields := make([]string, 0, 7)
	if payload.AdministratorContact != nil {
		fields = append(fields, "\"administratorContact\":"+canonicalAdministratorContact(*payload.AdministratorContact))
	}
	if payload.AllowedTaps != nil {
		fields = append(fields, "\"allowedTaps\":"+canonicalStrings(*payload.AllowedTaps))
	}
	fields = append(fields, "\"casks\":"+canonicalSection(payload.Casks))
	if payload.ForbiddenLicences != nil {
		fields = append(fields, "\"forbiddenLicences\":"+canonicalStrings(*payload.ForbiddenLicences))
	}
	if payload.ForbiddenPackages != nil {
		fields = append(fields, "\"forbiddenPackages\":"+canonicalPackageReferences(*payload.ForbiddenPackages))
	}
	fields = append(fields, "\"formulae\":"+canonicalSection(payload.Formulae), "\"schemaRevision\":"+quoteJSON(payload.SchemaRevision))
	if payload.UpgradeSafety != nil {
		fields = append(fields, "\"upgradeSafety\":"+canonicalUpgradeSafety(*payload.UpgradeSafety))
	}
	encoded := "{" + strings.Join(fields, ",") + "}"
	if uint64(len(encoded)) > effectivePolicyCanonicalPayloadBytes || !utf8.ValidString(encoded) {
		return nil, ErrInvalidProtocol
	}
	return []byte(encoded), nil
}
func canonicalUpgradeSafety(value EffectivePolicyBundleV2UpgradeSafety) string {
	packages := make([]string, len(value.Packages))
	for index, entry := range value.Packages {
		processes := make([]string, len(entry.BlockingProcesses))
		for i, process := range entry.BlockingProcesses {
			processes[i] = "{\"kind\":" + quoteJSON(process.Kind) + ",\"value\":" + quoteJSON(process.Value) + "}"
		}
		deadline := "null"
		if entry.DeadlineAt != nil {
			deadline = strconv.FormatUint(*entry.DeadlineAt, 10)
		}
		packages[index] = "{\"blockingBehavior\":" + quoteJSON(string(entry.BlockingBehavior)) + ",\"blockingProcesses\":[" + strings.Join(processes, ",") + "],\"deadlineAt\":" + deadline + ",\"package\":{\"identity\":" + quoteJSON(entry.Package.Identity) + ",\"kind\":" + quoteJSON(string(entry.Package.Kind)) + "},\"targetVersion\":" + quoteJSON(entry.TargetVersion) + ",\"upgradeRequirementId\":" + quoteJSON(entry.UpgradeRequirementID) + "}"
	}
	return "{\"packages\":[" + strings.Join(packages, ",") + "],\"quietHours\":{\"endMinute\":" + strconv.FormatUint(value.QuietHours.EndMinute, 10) + ",\"startMinute\":" + strconv.FormatUint(value.QuietHours.StartMinute, 10) + ",\"timeZone\":" + quoteJSON(value.QuietHours.TimeZone) + "}}"
}
func canonicalAdministratorContact(contact EffectivePolicyBundleV2AdministratorContact) string {
	return "{\"email\":" + quoteJSON(contact.Email) + "}"
}

func canonicalPackageReferences(values []EffectivePolicyBundleV2PackageReference) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = "{\"identity\":" + quoteJSON(value.Identity) + ",\"kind\":" + quoteJSON(string(value.Kind)) + "}"
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func canonicalSection(section EffectivePolicySectionV2) string {
	return "{\"admission\":" + quoteJSON(string(section.Admission)) + ",\"allowed\":" + canonicalStrings(section.Allowed) + ",\"prohibited\":" + canonicalStrings(section.Prohibited) + ",\"required\":" + canonicalStrings(section.Required) + "}"
}
func canonicalStrings(values []string) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = quoteJSON(value)
	}
	return "[" + strings.Join(parts, ",") + "]"
}

// quoteJSON writes value as an RFC 8785 (JCS) string, the same bytes the
// Swift and TypeScript writers emit and the v4 seam uses (issue #67). It
// copies bytes verbatim apart from the C0 escapes, so a caller must refuse a
// result that is not valid UTF-8, as CanonicalizeEffectivePolicyPayloadV2
// and CanonicalizeEffectivePolicyPayloadV3 do.
func quoteJSON(value string) string {
	var output strings.Builder
	output.Grow(len(value) + 2)
	appendPolicyJSONStringV4(&output, value)
	return output.String()
}

func BuildEffectivePolicySignedBytesV2(value EffectivePolicySignedEnvelopeV2) ([]byte, error) {
	if !validSignedEnvelope(value) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	digest, _ := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return concatenateFrames([][]byte{[]byte(effectivePolicyDomainV2), {effectivePolicyProtocolVersionV2}, instance, device, unsigned64(value.BaselineRevision), unsigned64(value.EffectiveRevision), unsigned64(value.SigningKeyEpoch), unsigned64(value.IssuedAt), digest, unsigned64(value.CanonicalPayloadLength)})
}

func parseEffectivePolicySignedBytesV2(raw []byte) (EffectivePolicySignedEnvelopeV2, error) {
	frames, err := parseFrames(raw, effectivePolicySignedFrames)
	if err != nil || string(frames[0]) != effectivePolicyDomainV2 || len(frames[1]) != 1 || frames[1][0] != effectivePolicyProtocolVersionV2 {
		return EffectivePolicySignedEnvelopeV2{}, ErrInvalidProtocol
	}
	instance, err := encodeUUID(frames[2])
	if err != nil {
		return EffectivePolicySignedEnvelopeV2{}, ErrInvalidProtocol
	}
	device, err := encodeUUID(frames[3])
	if err != nil {
		return EffectivePolicySignedEnvelopeV2{}, ErrInvalidProtocol
	}
	digest, err := encodeBase64URL32(frames[8])
	if err != nil {
		return EffectivePolicySignedEnvelopeV2{}, ErrInvalidProtocol
	}
	for _, frame := range [][]byte{frames[4], frames[5], frames[6], frames[7], frames[9]} {
		if len(frame) != int(effectivePolicyUnsignedIntegerFrameBytes) || mustUnsigned64(frame) > effectivePolicyMaximumSafeInteger {
			return EffectivePolicySignedEnvelopeV2{}, ErrInvalidProtocol
		}
	}
	value := EffectivePolicySignedEnvelopeV2{InstanceID: instance, DeviceID: device, BaselineRevision: mustUnsigned64(frames[4]), EffectiveRevision: mustUnsigned64(frames[5]), SigningKeyEpoch: mustUnsigned64(frames[6]), IssuedAt: mustUnsigned64(frames[7]), CanonicalPayloadSHA256: digest, CanonicalPayloadLength: mustUnsigned64(frames[9])}
	if !validSignedEnvelope(value) {
		return EffectivePolicySignedEnvelopeV2{}, ErrInvalidProtocol
	}
	return value, nil
}

func VerifyEffectivePolicySignatureV2(publicKey, signature string, envelope EffectivePolicySignedEnvelopeV2) (bool, error) {
	bytes, err := BuildEffectivePolicySignedBytesV2(envelope)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifySignature(publicKey, signature, bytes)
}

func validBundle(value EffectivePolicyBundleV2) bool {
	envelope := EffectivePolicySignedEnvelopeV2{InstanceID: value.InstanceID, DeviceID: value.DeviceID, BaselineRevision: value.BaselineRevision, EffectiveRevision: value.EffectiveRevision, SigningKeyEpoch: value.SigningKeyEpoch, IssuedAt: value.IssuedAt, CanonicalPayloadSHA256: value.CanonicalPayloadSHA256, CanonicalPayloadLength: value.CanonicalPayloadLength}
	if value.SchemaID != effectivePolicySchemaIDV2 || value.ProtocolVersion != effectivePolicyProtocolVersionV2 || !validSignedEnvelope(envelope) || !validPayload(value.Payload) || value.CanonicalPayloadLength > effectivePolicyCanonicalPayloadBytes {
		return false
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV2(value.Payload)
	if err != nil || uint64(len(payload)) != value.CanonicalPayloadLength {
		return false
	}
	digest := sha256.Sum256(payload)
	if value.CanonicalPayloadSHA256 != encodeBase64URL(digest[:]) {
		return false
	}
	return validSignatures(value.Signatures, value.SigningKeyEpoch)
}
func validSignedEnvelope(value EffectivePolicySignedEnvelopeV2) bool {
	_, a := decodeUUID(value.InstanceID)
	_, b := decodeUUID(value.DeviceID)
	_, c := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return a == nil && b == nil && c == nil && allSafe(value.BaselineRevision, value.EffectiveRevision, value.SigningKeyEpoch, value.IssuedAt, value.CanonicalPayloadLength) && value.CanonicalPayloadLength <= effectivePolicyCanonicalPayloadBytes
}
func validSignatures(values []EffectivePolicySignatureV2, epoch uint64) bool {
	if len(values) == 0 || len(values) > int(effectivePolicyMaximumSignatures) {
		return false
	}
	var previous uint64
	for i, value := range values {
		if !safe(value.Epoch) || (i > 0 && value.Epoch <= previous) || value.Epoch > epoch {
			return false
		}
		if _, err := decodeP1363Signature(value.Signature); err != nil {
			return false
		}
		previous = value.Epoch
	}
	return previous == epoch
}
func validPayload(value EffectivePolicyPayloadV2) bool {
	return value.SchemaRevision == effectivePolicyPayloadSchemaRevisionV2 && validSection(value.Formulae) && validSection(value.Casks) &&
		(value.ForbiddenLicences == nil || validForbiddenLicences(*value.ForbiddenLicences)) &&
		(value.ForbiddenPackages == nil || validForbiddenPackages(*value.ForbiddenPackages)) &&
		(value.AllowedTaps == nil || validAllowedTaps(*value.AllowedTaps)) &&
		(value.AdministratorContact == nil || validAdministratorContact(*value.AdministratorContact)) &&
		(value.UpgradeSafety == nil || validUpgradeSafety(*value.UpgradeSafety))
}
func validUpgradeSafety(value EffectivePolicyBundleV2UpgradeSafety) bool {
	if value.QuietHours.StartMinute > effectivePolicyUpgradeSafetyMinuteOfDayMaximum || value.QuietHours.EndMinute > effectivePolicyUpgradeSafetyMinuteOfDayMaximum || !upgradeSafetyTimeZonePattern.MatchString(value.QuietHours.TimeZone) || len(value.Packages) > int(effectivePolicyUpgradeSafetyPackageEntries) {
		return false
	}
	previous := ""
	for _, entry := range value.Packages {
		key := string(entry.Package.Kind) + "\x00" + entry.Package.Identity
		if (entry.Package.Kind != EffectivePolicyBundleV2PackageReferenceKindFormula && entry.Package.Kind != EffectivePolicyBundleV2PackageReferenceKindCask) || !validIdentity(entry.Package.Identity) || key <= previous || len(entry.TargetVersion) == 0 || uint64(len(entry.TargetVersion)) > effectivePolicyUpgradeSafetyTargetVersionUTF8Bytes {
			return false
		}
		if _, err := decodeUUID(entry.UpgradeRequirementID); err != nil {
			return false
		}
		if entry.DeadlineAt != nil && !safe(*entry.DeadlineAt) {
			return false
		}
		if entry.BlockingBehavior != EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer && entry.BlockingBehavior != EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorNotifyThenProceed && entry.BlockingBehavior != EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorProceed {
			return false
		}
		if len(entry.BlockingProcesses) > int(effectivePolicyBlockingProcessIdentifiersPerPackage) || entry.BlockingBehavior == EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer && len(entry.BlockingProcesses) == 0 {
			return false
		}
		processPrevious := ""
		for _, process := range entry.BlockingProcesses {
			if process.Kind != effectivePolicyUpgradeSafetyBlockingProcessKindV2 || len(process.Value) == 0 || uint64(len(process.Value)) > uint64(effectivePolicyBlockingProcessIdentifierUTF8Bytes) || !upgradeSafetyBlockerPattern.MatchString(process.Value) || process.Value <= processPrevious {
				return false
			}
			processPrevious = process.Value
		}
		previous = key
	}
	return true
}
func validAdministratorContact(contact EffectivePolicyBundleV2AdministratorContact) bool {
	return uint64(len(contact.Email)) <= uint64(effectivePolicyAdministratorContactEmailMaxLength) &&
		administratorEmailPattern.MatchString(contact.Email)
}
func validForbiddenLicences(values []string) bool {
	if len(values) > int(effectivePolicyForbiddenLicencesMaxItems) {
		return false
	}
	for i, value := range values {
		if uint64(len(value)) > uint64(effectivePolicyForbiddenLicenceIdentifierMaxLength) || !spdxLicencePattern.MatchString(value) || (i > 0 && values[i-1] >= value) {
			return false
		}
	}
	return true
}
func validForbiddenPackages(values []EffectivePolicyBundleV2PackageReference) bool {
	if len(values) > int(effectivePolicyForbiddenPackagesMaxItems) {
		return false
	}
	previous := ""
	for _, value := range values {
		if value.Kind != EffectivePolicyBundleV2PackageReferenceKindFormula && value.Kind != EffectivePolicyBundleV2PackageReferenceKindCask || !validIdentity(value.Identity) {
			return false
		}
		key := string(value.Kind) + "\x00" + value.Identity
		if key <= previous {
			return false
		}
		previous = key
	}
	return true
}
func validAllowedTaps(values []string) bool {
	if len(values) > int(effectivePolicyAllowedTapsMaxItems) {
		return false
	}
	for i, value := range values {
		if uint64(len(value)) > uint64(effectivePolicyAllowedTapMaxLength) || !tapIdentityPattern.MatchString(value) || (i > 0 && values[i-1] >= value) {
			return false
		}
	}
	return true
}
func validSection(value EffectivePolicySectionV2) bool {
	if value.Admission != EffectivePolicyAdmissionV2Open && value.Admission != EffectivePolicyAdmissionV2Allowlist || !validIdentityList(value.Allowed) || !validIdentityList(value.Required) || !validIdentityList(value.Prohibited) {
		return false
	}
	if value.Admission == EffectivePolicyAdmissionV2Open && len(value.Allowed) > int(effectivePolicyOpenAdmissionAllowedMaxItems) {
		return false
	}
	for _, required := range value.Required {
		if contains(value.Prohibited, required) || (value.Admission == EffectivePolicyAdmissionV2Allowlist && !contains(value.Allowed, required)) {
			return false
		}
	}
	return true
}
func validIdentityList(values []string) bool {
	if len(values) > int(effectivePolicyAllowedMaxItems) {
		return false
	}
	for i, value := range values {
		if !validIdentity(value) || (i > 0 && values[i-1] >= value) {
			return false
		}
	}
	return true
}
func validIdentity(value string) bool {
	return uint64(len(value)) <= uint64(effectivePolicyPackageIdentityMaxLength) && identityPattern.MatchString(value)
}
func contains(values []string, wanted string) bool {
	return sort.SearchStrings(values, wanted) < len(values) && values[sort.SearchStrings(values, wanted)] == wanted
}
func safe(value uint64) bool { return value <= effectivePolicyMaximumSafeInteger }
func allSafe(values ...uint64) bool {
	for _, value := range values {
		if !safe(value) {
			return false
		}
	}
	return true
}

func concatenateFrames(frames [][]byte) ([]byte, error) {
	var length int
	limit := (1 << (effectivePolicyFrameLengthBytes * 8)) - 1
	for _, frame := range frames {
		if len(frame) > limit {
			return nil, ErrInvalidProtocol
		}
		length += int(effectivePolicyFrameLengthBytes) + len(frame)
	}
	out := make([]byte, 0, length)
	for _, frame := range frames {
		var prefix [2]byte
		binary.BigEndian.PutUint16(prefix[:], uint16(len(frame)))
		out = append(out, prefix[:]...)
		out = append(out, frame...)
	}
	return out, nil
}
func parseFrames(raw []byte, count int) ([][]byte, error) {
	frames := make([][]byte, 0, count)
	for offset := 0; offset < len(raw); {
		if len(frames) == count || offset+int(effectivePolicyFrameLengthBytes) > len(raw) {
			return nil, ErrInvalidProtocol
		}
		length := int(binary.BigEndian.Uint16(raw[offset:]))
		offset += int(effectivePolicyFrameLengthBytes)
		if offset+length > len(raw) {
			return nil, ErrInvalidProtocol
		}
		frames = append(frames, append([]byte(nil), raw[offset:offset+length]...))
		offset += length
	}
	if len(frames) != count {
		return nil, ErrInvalidProtocol
	}
	return frames, nil
}
func unsigned64(value uint64) []byte {
	output := make([]byte, effectivePolicyUnsignedIntegerFrameBytes)
	binary.BigEndian.PutUint64(output, value)
	return output
}
func mustUnsigned64(value []byte) uint64 { return binary.BigEndian.Uint64(value) }
func decodeUUID(value string) ([]byte, error) {
	if len(value) != int(effectivePolicyUuidTextBytes) || strings.ToLower(value) != value || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return nil, ErrInvalidProtocol
	}
	raw := strings.ReplaceAll(value, "-", "")
	out, err := hex.DecodeString(raw)
	if err != nil || len(out) != int(effectivePolicyUuidBytes) {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}
func encodeUUID(value []byte) (string, error) {
	if len(value) != int(effectivePolicyUuidBytes) {
		return "", ErrInvalidProtocol
	}
	raw := hex.EncodeToString(value)
	return fmt.Sprintf("%s-%s-%s-%s-%s", raw[:8], raw[8:12], raw[12:16], raw[16:20], raw[20:]), nil
}
func decodeBase64URL32(value string) ([]byte, error) {
	if len(value) != int(effectivePolicyBase64url32TextBytes) {
		return nil, ErrInvalidProtocol
	}
	out, err := decodeBase64URL(value)
	if err != nil || len(out) != int(effectivePolicyPayloadDigestBytes) {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}
func encodeBase64URL32(value []byte) (string, error) {
	if len(value) != int(effectivePolicyPayloadDigestBytes) {
		return "", ErrInvalidProtocol
	}
	return encodeBase64URL(value), nil
}
func decodeBase64URL(value string) ([]byte, error) {
	out, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(out) != value {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}
func encodeBase64URL(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }
func decodeP256PublicKey(value string) ([]byte, error) {
	if len(value) != int(effectivePolicyP256PublicKeyTextBytes) {
		return nil, ErrInvalidProtocol
	}
	raw, err := decodeBase64URL(value)
	if err != nil || len(raw) != int(effectivePolicyPublicKeyBytes) || raw[0] != 4 {
		return nil, ErrInvalidProtocol
	}
	curve := elliptic.P256()
	x, y := elliptic.Unmarshal(curve, raw)
	if x == nil || y == nil || !curve.IsOnCurve(x, y) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
func decodeP1363Signature(value string) ([]byte, error) {
	if len(value) != int(effectivePolicyP1363SignatureTextBytes) {
		return nil, ErrInvalidProtocol
	}
	raw, err := decodeBase64URL(value)
	if err != nil || len(raw) != int(effectivePolicySignatureBytes) {
		return nil, ErrInvalidProtocol
	}
	n := elliptic.P256().Params().N
	r, s := new(big.Int).SetBytes(raw[:len(raw)/2]), new(big.Int).SetBytes(raw[len(raw)/2:])
	half := new(big.Int).Rsh(new(big.Int).Set(n), 1)
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 || s.Cmp(half) > 0 {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
func verifySignature(publicKey, signature string, signed []byte) (bool, error) {
	point, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	raw, err := decodeP1363Signature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	curve := elliptic.P256()
	x, y := elliptic.Unmarshal(curve, point)
	digest := sha256.Sum256(signed)
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: curve, X: x, Y: y}, digest[:], new(big.Int).SetBytes(raw[:len(raw)/2]), new(big.Int).SetBytes(raw[len(raw)/2:])), nil
}

type jsonPreflight struct {
	raw                                         []byte
	position, nodes, maximumNodes, maximumDepth int
	// plainMemberNames refuses a member name written with any escape, so a
	// name is matched by its original bytes as the other languages' readers do.
	plainMemberNames bool
	// canonicalUnsignedNumbers refuses signed, leading-zero, fractional and
	// exponent number spellings, accepting only 0 or [1-9][0-9]*.
	canonicalUnsignedNumbers bool
}

func (p *jsonPreflight) nodeLimit() int {
	if p.maximumNodes != 0 {
		return p.maximumNodes
	}
	return int(effectivePolicyAggregateJsonNodes)
}
func (p *jsonPreflight) depthLimit() int {
	if p.maximumDepth != 0 {
		return p.maximumDepth
	}
	return int(effectivePolicyNestingDepth)
}

func (p *jsonPreflight) run() error {
	p.space()
	if err := p.value(0); err != nil {
		return err
	}
	p.space()
	if p.position != len(p.raw) {
		return ErrInvalidProtocol
	}
	return nil
}
func (p *jsonPreflight) value(depth int) error {
	p.nodes++
	if p.nodes > p.nodeLimit() {
		return ErrInvalidProtocol
	}
	if p.position >= len(p.raw) {
		return ErrInvalidProtocol
	}
	switch p.raw[p.position] {
	case '{':
		return p.object(depth + 1)
	case '[':
		return p.array(depth + 1)
	case '"':
		_, err := p.string()
		return err
	case 't':
		return p.literal("true")
	case 'f':
		return p.literal("false")
	case 'n':
		return p.literal("null")
	default:
		return p.number()
	}
}
func (p *jsonPreflight) object(depth int) error {
	if depth > p.depthLimit() {
		return ErrInvalidProtocol
	}
	p.position++
	p.space()
	if p.take('}') {
		return nil
	}
	keys := map[string]struct{}{}
	for {
		start := p.position
		key, err := p.string()
		if err != nil || (p.plainMemberNames && bytes.IndexByte(p.raw[start:p.position], '\\') >= 0) {
			return ErrInvalidProtocol
		}
		if _, ok := keys[key]; ok {
			return ErrInvalidProtocol
		}
		keys[key] = struct{}{}
		p.space()
		if !p.take(':') {
			return ErrInvalidProtocol
		}
		p.space()
		if err := p.value(depth); err != nil {
			return err
		}
		p.space()
		if p.take('}') {
			return nil
		}
		if !p.take(',') {
			return ErrInvalidProtocol
		}
		p.space()
	}
}
func (p *jsonPreflight) array(depth int) error {
	if depth > p.depthLimit() {
		return ErrInvalidProtocol
	}
	p.position++
	p.space()
	if p.take(']') {
		return nil
	}
	for {
		if err := p.value(depth); err != nil {
			return err
		}
		p.space()
		if p.take(']') {
			return nil
		}
		if !p.take(',') {
			return ErrInvalidProtocol
		}
		p.space()
	}
}
func (p *jsonPreflight) string() (string, error) {
	start := p.position
	if !p.take('"') {
		return "", ErrInvalidProtocol
	}
	for p.position < len(p.raw) {
		b := p.raw[p.position]
		if b == '"' {
			p.position++
			var value string
			if err := json.Unmarshal(p.raw[start:p.position], &value); err != nil {
				return "", ErrInvalidProtocol
			}
			return value, nil
		}
		if b < 0x20 {
			return "", ErrInvalidProtocol
		}
		if b == '\\' {
			p.position++
			if p.position >= len(p.raw) {
				return "", ErrInvalidProtocol
			}
			escaped := p.raw[p.position]
			if escaped == 'u' {
				unit, err := p.hexUnit(p.position + 1)
				if err != nil {
					return "", err
				}
				p.position += 5
				if unit >= 0xd800 && unit <= 0xdbff {
					if p.position+6 > len(p.raw) || p.raw[p.position] != '\\' || p.raw[p.position+1] != 'u' {
						return "", ErrInvalidProtocol
					}
					low, err := p.hexUnit(p.position + 2)
					if err != nil || low < 0xdc00 || low > 0xdfff {
						return "", ErrInvalidProtocol
					}
					p.position += 6
				} else if unit >= 0xdc00 && unit <= 0xdfff {
					return "", ErrInvalidProtocol
				}
			} else if !bytes.ContainsRune([]byte{'"', '\\', '/', 'b', 'f', 'n', 'r', 't'}, rune(escaped)) {
				return "", ErrInvalidProtocol
			} else {
				p.position++
			}
		} else {
			p.position++
		}
	}
	return "", ErrInvalidProtocol
}
func (p *jsonPreflight) hexUnit(start int) (uint16, error) {
	if start+4 > len(p.raw) {
		return 0, ErrInvalidProtocol
	}
	var result uint16
	for _, b := range p.raw[start : start+4] {
		var n byte
		switch {
		case b >= '0' && b <= '9':
			n = b - '0'
		case b >= 'a' && b <= 'f':
			n = b - 'a' + 10
		case b >= 'A' && b <= 'F':
			n = b - 'A' + 10
		default:
			return 0, ErrInvalidProtocol
		}
		result = result<<4 | uint16(n)
	}
	return result, nil
}
func (p *jsonPreflight) literal(expected string) error {
	if len(p.raw)-p.position < len(expected) || string(p.raw[p.position:p.position+len(expected)]) != expected {
		return ErrInvalidProtocol
	}
	p.position += len(expected)
	return nil
}
func (p *jsonPreflight) number() error {
	start := p.position
	if p.canonicalUnsignedNumbers {
		if p.take('0') {
			if p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
				return ErrInvalidProtocol
			}
		} else {
			if p.position >= len(p.raw) || p.raw[p.position] < '1' || p.raw[p.position] > '9' {
				return ErrInvalidProtocol
			}
			p.position++
			for p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
				p.position++
			}
		}
		if p.position < len(p.raw) && (p.raw[p.position] == '.' || p.raw[p.position] == 'e' || p.raw[p.position] == 'E') {
			return ErrInvalidProtocol
		}
		return nil
	}
	if p.take('-') && p.position == len(p.raw) {
		return ErrInvalidProtocol
	}
	if p.take('0') {
		if p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
			return ErrInvalidProtocol
		}
	} else {
		if p.position >= len(p.raw) || p.raw[p.position] < '1' || p.raw[p.position] > '9' {
			return ErrInvalidProtocol
		}
		p.position++
		for p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
			p.position++
		}
	}
	if p.take('.') {
		if !p.digits() {
			return ErrInvalidProtocol
		}
	}
	if p.position < len(p.raw) && (p.raw[p.position] == 'e' || p.raw[p.position] == 'E') {
		p.position++
		p.take('+')
		p.take('-')
		if !p.digits() {
			return ErrInvalidProtocol
		}
	}
	if p.position == start {
		return ErrInvalidProtocol
	}
	return nil
}
func (p *jsonPreflight) digits() bool {
	start := p.position
	for p.position < len(p.raw) && p.raw[p.position] >= '0' && p.raw[p.position] <= '9' {
		p.position++
	}
	return p.position > start
}
func (p *jsonPreflight) space() {
	for p.position < len(p.raw) && bytes.ContainsRune([]byte(" \t\r\n"), rune(p.raw[p.position])) {
		p.position++
	}
}
func (p *jsonPreflight) take(want byte) bool {
	if p.position < len(p.raw) && p.raw[p.position] == want {
		p.position++
		return true
	}
	return false
}

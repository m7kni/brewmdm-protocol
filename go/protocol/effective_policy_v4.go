package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
)

// DecodeEffectivePolicyTransportV4 checks budgets on the complete original wire
// bytes before interpreting inherited fields. It never verifies a v2/v3 projection.
func DecodeEffectivePolicyTransportV4(raw []byte, capabilities []string) (EffectivePolicyBundleV4, error) {
	var value EffectivePolicyBundleV4
	if err := decodeStrictJSON(raw, &value); err != nil {
		return EffectivePolicyBundleV4{}, ErrInvalidProtocol
	}
	if !validPolicyShapeV4(raw, reflect.TypeOf(value), false) || !validBundleV4(value, capabilities) {
		return EffectivePolicyBundleV4{}, ErrInvalidProtocol
	}
	return value, nil
}

// validPolicyShapeV4 closes every nested struct against its exact JSON tags,
// including case, required members and explicit null. The original preflight
// must already have rejected duplicate keys, unsafe numbers and malformed text.
// Only required pointer members (the inherited nullable deadline) permit null.
func validPolicyShapeV4(raw json.RawMessage, typ reflect.Type, nullable bool) bool {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nullable
	}
	switch typ.Kind() {
	case reflect.Pointer:
		return validPolicyShapeV4(raw, typ.Elem(), false)
	case reflect.Struct:
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil || object == nil {
			return false
		}
		seen := 0
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			tag := strings.Split(field.Tag.Get("json"), ",")
			name := tag[0]
			optional := len(tag) > 1 && tag[1] == "omitempty"
			child, present := object[name]
			if !present {
				if !optional {
					return false
				}
				continue
			}
			seen++
			if name == "adminScripts" {
				// The new section has canonical unsigned integer tokens on the
				// wire. Check before the inherited normaliser can erase spelling.
				var original []AdminScriptV1
				if json.Unmarshal(child, &original) != nil {
					return false
				}
			}
			if !validPolicyShapeV4(child, field.Type, !optional && field.Type.Kind() == reflect.Pointer) {
				return false
			}
		}
		return seen == len(object)
	case reflect.Slice:
		var array []json.RawMessage
		if json.Unmarshal(raw, &array) != nil || array == nil {
			return false
		}
		for _, child := range array {
			if !validPolicyShapeV4(child, typ.Elem(), false) {
				return false
			}
		}
	}
	return true
}

func BuildEffectivePolicySignedBytesV4(value EffectivePolicyBundleV4, capabilities []string) ([]byte, error) {
	if !validBundleV4(value, capabilities) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	digest, _ := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return concatenateFrames([][]byte{[]byte(effectivePolicyDomainV2), {4}, instance, device, unsigned64(value.BaselineRevision), unsigned64(value.EffectiveRevision), unsigned64(value.SigningKeyEpoch), unsigned64(value.IssuedAt), digest, unsigned64(value.CanonicalPayloadLength)})
}

func VerifyEffectivePolicySignatureV4(publicKey, signature string, value EffectivePolicyBundleV4, capabilities []string) (bool, error) {
	signed, err := BuildEffectivePolicySignedBytesV4(value, capabilities)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifySignature(publicKey, signature, signed)
}

// CanonicalizeEffectivePolicyPayloadV4 is a data transformation, not actor or
// reader authority. Raw maximum spelling and validated array order are retained.
func CanonicalizeEffectivePolicyPayloadV4(payload EffectivePolicyPayloadV4) ([]byte, error) {
	if !validPayloadV4(payload) {
		return nil, ErrInvalidProtocol
	}
	var output strings.Builder
	if !appendCanonicalPolicyValueV4(&output, reflect.ValueOf(payload)) {
		return nil, ErrInvalidProtocol
	}
	encoded := []byte(output.String())
	if uint64(len(encoded)) > effectivePolicyCanonicalPayloadBytes {
		return nil, ErrInvalidProtocol
	}
	return encoded, nil
}

// Render only the validated V4 model, not arbitrary JSON or a legacy policy.
// All generated member names are fixed ASCII, whose byte order is also RFC8785
// UTF-16 member order. Preserve array order, present optional empty arrays and
// required nullable pointers; nil required slices canonicalize as empty arrays,
// as in the inherited canonical contract (wire ingress still rejects null).
func appendCanonicalPolicyValueV4(output *strings.Builder, value reflect.Value) bool {
	switch value.Kind() {
	case reflect.String:
		appendPolicyJSONStringV4(output, value.String())
	case reflect.Uint64:
		output.WriteString(strconv.FormatUint(value.Uint(), 10))
	case reflect.Pointer:
		if value.IsNil() {
			output.WriteString("null")
		} else {
			return appendCanonicalPolicyValueV4(output, value.Elem())
		}
	case reflect.Slice:
		output.WriteByte('[')
		for i := 0; i < value.Len(); i++ {
			if i > 0 {
				output.WriteByte(',')
			}
			if !appendCanonicalPolicyValueV4(output, value.Index(i)) {
				return false
			}
		}
		output.WriteByte(']')
	case reflect.Struct:
		type member struct {
			name  string
			value reflect.Value
		}
		members := make([]member, 0, value.NumField())
		for i := 0; i < value.NumField(); i++ {
			field := value.Field(i)
			tag := strings.Split(value.Type().Field(i).Tag.Get("json"), ",")
			if tag[0] == "" || tag[0] == "-" {
				return false
			}
			optional := len(tag) > 1 && tag[1] == "omitempty"
			if optional && (field.Kind() == reflect.Pointer || field.Kind() == reflect.Slice) && field.IsNil() {
				continue
			}
			members = append(members, member{tag[0], field})
		}
		sort.Slice(members, func(i, j int) bool { return members[i].name < members[j].name })
		output.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				output.WriteByte(',')
			}
			appendPolicyJSONStringV4(output, m.name)
			output.WriteByte(':')
			if !appendCanonicalPolicyValueV4(output, m.value) {
				return false
			}
		}
		output.WriteByte('}')
	default:
		return false
	}
	return true
}

// Input strings have already passed strict UTF-8 validation. RFC8785 uses the
// five short JSON control escapes, lowercase \\u00xx for other C0 controls, and
// literal Unicode otherwise: no Go-only escapes, HTML/line-separator escaping,
// replacement decoding, slash escaping or Unicode normalization.
func appendPolicyJSONStringV4(output *strings.Builder, text string) {
	const hex = "0123456789abcdef"
	output.WriteByte('"')
	for i := 0; i < len(text); i++ {
		b := text[i]
		switch b {
		case '"', '\\':
			output.WriteByte('\\')
			output.WriteByte(b)
		case '\b':
			output.WriteString(`\b`)
		case '\t':
			output.WriteString(`\t`)
		case '\n':
			output.WriteString(`\n`)
		case '\f':
			output.WriteString(`\f`)
		case '\r':
			output.WriteString(`\r`)
		default:
			if b < 0x20 {
				output.WriteString(`\u00`)
				output.WriteByte(hex[b>>4])
				output.WriteByte(hex[b&0xf])
			} else {
				output.WriteByte(b)
			}
		}
	}
	output.WriteByte('"')
}

func validPayloadV4(value EffectivePolicyPayloadV4) bool {
	// Inherited semantic validators only: no signing, verification or persistence of
	// this temporary representation, and no removal of a restriction from authority.
	inherited := EffectivePolicyPayloadV3{SchemaRevision: "brewmdm.effective-policy/v3", Formulae: value.Formulae, Casks: value.Casks, ForbiddenLicences: value.ForbiddenLicences, ForbiddenPackages: value.ForbiddenPackages, AllowedTaps: value.AllowedTaps, AdministratorContact: value.AdministratorContact, UpgradeSafety: value.UpgradeSafety, VersionLockAssignment: value.VersionLockAssignment}
	if value.SchemaRevision != "brewmdm.effective-policy/v4" || !validPayloadV3(inherited) || !validPolicyStringsV4(reflect.ValueOf(value)) {
		return false
	}
	if value.AdminScripts != nil && !validAdminScriptsV1(value.AdminScripts) {
		return false
	}
	if value.VersionCeilings == nil {
		return true
	}
	if len(value.VersionCeilings) == 0 || uint64(len(value.VersionCeilings)) > packageversion.VersionCeilingsEntriesV1 {
		return false
	}
	for i, c := range value.VersionCeilings {
		if !validIdentity(c.Package.Identity) || packageversion.ComparePackageVersionsV1(string(c.Package.Kind), c.MaximumVersion, c.MaximumVersion).Relation != packageversion.RelationEqualV1 {
			return false
		}
		if i > 0 {
			p := value.VersionCeilings[i-1].Package
			if p.Kind > c.Package.Kind || (p.Kind == c.Package.Kind && p.Identity >= c.Package.Identity) {
				return false
			}
		}
	}
	return true
}

func validPolicyStringsV4(value reflect.Value) bool {
	switch value.Kind() {
	case reflect.String:
		return utf8.ValidString(value.String())
	case reflect.Pointer:
		if !value.IsNil() {
			return validPolicyStringsV4(value.Elem())
		}
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if !validPolicyStringsV4(value.Field(i)) {
				return false
			}
		}
	case reflect.Slice:
		for i := 0; i < value.Len(); i++ {
			if !validPolicyStringsV4(value.Index(i)) {
				return false
			}
		}
	}
	return true
}

func validBundleV4(value EffectivePolicyBundleV4, capabilities []string) bool {
	supported := slices.Contains(capabilities, deviceauthv2.VersionCeilingsEnforcementCapabilityV1)
	if value.Payload.AdminScripts != nil && !slices.Contains(capabilities, deviceauthv2.AdminScriptPolicyCapabilityV1) {
		return false
	}
	envelope := EffectivePolicySignedEnvelopeV2{InstanceID: value.InstanceID, DeviceID: value.DeviceID, BaselineRevision: value.BaselineRevision, EffectiveRevision: value.EffectiveRevision, SigningKeyEpoch: value.SigningKeyEpoch, IssuedAt: value.IssuedAt, CanonicalPayloadSHA256: value.CanonicalPayloadSHA256, CanonicalPayloadLength: value.CanonicalPayloadLength}
	if !supported || value.SchemaID != EffectivePolicySchemaIDV4 || value.ProtocolVersion != 4 || !validSignedEnvelope(envelope) || !supportsAssignment(value.Payload.VersionLockAssignment, capabilities, value.EffectiveRevision) || !validSignatures(value.Signatures, value.SigningKeyEpoch) {
		return false
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV4(value.Payload)
	if err != nil || uint64(len(payload)) != value.CanonicalPayloadLength {
		return false
	}
	digest := sha256.Sum256(payload)
	if value.CanonicalPayloadSHA256 != encodeBase64URL(digest[:]) {
		return false
	}
	// Budget the complete canonical transport, retaining the exact canonical
	// payload (including present empty inherited optional arrays). Marshaling the
	// model directly would lose those arrays through omitempty. Original ingress
	// was already budgeted before any synthesis; this also protects producers.
	type bundleWithoutMethods EffectivePolicyBundleV4
	wire := struct {
		Payload json.RawMessage `json:"payload"`
		*bundleWithoutMethods
	}{Payload: payload, bundleWithoutMethods: (*bundleWithoutMethods)(&value)}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(wire) != nil {
		return false
	}
	raw := output.Bytes()
	raw = raw[:len(raw)-1] // Encoder's final newline is not part of the transport.
	if uint64(len(raw)) > effectivePolicyOuterIngressBytes {
		return false
	}
	return (&jsonPreflight{raw: raw}).run() == nil
}

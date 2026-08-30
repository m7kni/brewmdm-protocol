package versionlock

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
	"io"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"time"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid version-lock visibility protocol")

var (
	packageIdentityPatternV1 = regexp.MustCompile(PackageIdentityPatternV1)
	timestampPatternV1       = regexp.MustCompile(TimestampPatternV1)
	base64URL32PatternV1     = regexp.MustCompile(Base64URL32PatternV1)
	base64URL64PatternV1     = regexp.MustCompile(Base64URL64PatternV1)
)

type PlatformV1 struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}
type BottleV1 struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Tag          string `json:"tag"`
	SHA256       string `json:"sha256"`
}
type FormulaV1 struct {
	Identity     string     `json:"identity"`
	Version      string     `json:"version"`
	Revision     uint64     `json:"revision"`
	Dependencies []string   `json:"dependencies"`
	Bottles      []BottleV1 `json:"bottles"`
}
type SnapshotV1 struct {
	ID        string `json:"id"`
	TapCommit string `json:"tapCommit"`
}
type ManifestV1 struct {
	SchemaID             string       `json:"schemaId"`
	SchemaVersion        uint64       `json:"schemaVersion"`
	ManifestID           string       `json:"manifestId"`
	CreatedAt            string       `json:"createdAt"`
	GeneratorVersion     string       `json:"generatorVersion"`
	BrewfileSourceDigest string       `json:"brewfileSourceDigest"`
	Snapshot             SnapshotV1   `json:"snapshot"`
	Platforms            []PlatformV1 `json:"platforms"`
	Formulae             []FormulaV1  `json:"formulae"`
}
type SignatureV1 struct {
	Purpose   string `json:"purpose"`
	Domain    string `json:"domain"`
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}
type ApplicationReceiptV1 struct {
	SchemaID               string      `json:"schemaId"`
	ProtocolVersion        uint64      `json:"protocolVersion"`
	InstanceID             string      `json:"instanceId"`
	DeviceID               string      `json:"deviceId"`
	DeviceKeyID            string      `json:"deviceKeyId"`
	DeviceKeyFingerprint   string      `json:"deviceKeyFingerprint"`
	DeviceAuthorityVersion uint64      `json:"deviceAuthorityVersion"`
	ReceiptID              string      `json:"receiptId"`
	EffectiveRevision      uint64      `json:"effectiveRevision"`
	ManifestDigest         string      `json:"manifestDigest"`
	Outcome                OutcomeV1   `json:"outcome"`
	Reason                 *string     `json:"reason,omitempty"`
	OccurredAt             string      `json:"occurredAt"`
	Signature              SignatureV1 `json:"signature"`
}

func DecodeManifestV1(raw []byte) (ManifestV1, error) {
	var value ManifestV1
	if uint64(len(raw)) > ManifestIngressBytesV1 || !strictJSON(raw, NestingDepthV1, AggregateJSONNodesV1) || decodeClosed(raw, &value) != nil || validateManifest(value) != nil {
		return ManifestV1{}, ErrInvalidProtocol
	}
	canonical, _, err := CanonicalManifestV1(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ManifestV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func CanonicalManifestV1(input ManifestV1) ([]byte, string, error) {
	value := input
	value.Platforms = append([]PlatformV1(nil), input.Platforms...)
	sort.Slice(value.Platforms, func(i, j int) bool { return platformKey(value.Platforms[i]) < platformKey(value.Platforms[j]) })
	value.Formulae = append([]FormulaV1(nil), input.Formulae...)
	for i := range value.Formulae {
		value.Formulae[i].Dependencies = append([]string{}, value.Formulae[i].Dependencies...)
		sort.Strings(value.Formulae[i].Dependencies)
		value.Formulae[i].Bottles = append([]BottleV1(nil), value.Formulae[i].Bottles...)
		sort.Slice(value.Formulae[i].Bottles, func(a, b int) bool {
			return bottleKey(value.Formulae[i].Bottles[a]) < bottleKey(value.Formulae[i].Bottles[b])
		})
	}
	sort.Slice(value.Formulae, func(i, j int) bool { return value.Formulae[i].Identity < value.Formulae[j].Identity })
	if validateManifest(value) != nil {
		return nil, "", ErrInvalidProtocol
	}
	var object any
	raw, err := encodeCanonicalJSON(value)
	if err != nil || json.Unmarshal(raw, &object) != nil {
		return nil, "", ErrInvalidProtocol
	}
	canonical, err := encodeCanonicalJSON(object)
	if err != nil {
		return nil, "", ErrInvalidProtocol
	}
	sum := sha256.Sum256(canonical)
	return canonical, hex.EncodeToString(sum[:]), nil
}

func encodeCanonicalJSON(value any) ([]byte, error) {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	encoded := out.Bytes()
	if len(encoded) == 0 || encoded[len(encoded)-1] != '\n' {
		return nil, ErrInvalidProtocol
	}
	return append([]byte(nil), encoded[:len(encoded)-1]...), nil
}

func DecodeApplicationReceiptV1(raw []byte) (ApplicationReceiptV1, error) {
	var value ApplicationReceiptV1
	if uint64(len(raw)) > ReceiptIngressBytesV1 || !strictJSON(raw, NestingDepthV1, AggregateJSONNodesV1) || decodeClosed(raw, &value) != nil || validateReceipt(value) != nil {
		return ApplicationReceiptV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func BuildApplicationReceiptSignedBytesV1(value ApplicationReceiptV1) ([]byte, error) {
	if validateReceipt(value) != nil {
		return nil, ErrInvalidProtocol
	}
	reason := []byte{}
	if value.Reason != nil {
		reason = []byte(*value.Reason)
	}
	instance, e1 := uuidBytes(value.InstanceID)
	device, e2 := uuidBytes(value.DeviceID)
	key, e3 := uuidBytes(value.DeviceKeyID)
	receipt, e4 := uuidBytes(value.ReceiptID)
	fp, e5 := decodeCanonicalBase64URL(value.DeviceKeyFingerprint, DigestBytesV1, base64URL32PatternV1)
	digest, e6 := hex.DecodeString(value.ManifestDigest)
	if first(e1, e2, e3, e4, e5, e6) != nil || uint64(len(digest)) != DigestBytesV1 {
		return nil, ErrInvalidProtocol
	}
	parts := [][]byte{[]byte(ReceiptDomainV1), {byte(ProtocolVersionV1)}, instance, device, key, fp, uint64Bytes(value.DeviceAuthorityVersion), receipt, uint64Bytes(value.EffectiveRevision), digest, []byte(value.Outcome), reason, []byte(value.OccurredAt)}
	if uint64(len(parts)) != SignedFramesV1 {
		return nil, ErrInvalidProtocol
	}
	return frame(parts)
}

func VerifyApplicationReceiptV1(value ApplicationReceiptV1, publicKey []byte) error {
	raw, err := BuildApplicationReceiptSignedBytesV1(value)
	if err != nil {
		return err
	}
	sig, err := decodeCanonicalBase64URL(value.Signature.Value, SignatureBytesV1, base64URL64PatternV1)
	if err != nil {
		return ErrInvalidProtocol
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), publicKey)
	if x == nil {
		return ErrInvalidProtocol
	}
	half := int(SignatureBytesV1 / 2)
	r := new(big.Int).SetBytes(sig[:half])
	s := new(big.Int).SetBytes(sig[half:])
	n := elliptic.P256().Params().N
	if r.Sign() <= 0 || r.Cmp(n) >= 0 || s.Sign() <= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		return ErrInvalidProtocol
	}
	sum := sha256.Sum256(raw)
	if !ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, sum[:], r, s) {
		return ErrInvalidProtocol
	}
	return nil
}

func validateManifest(v ManifestV1) error {
	if v.SchemaID != ManifestSchemaIDV1 || v.SchemaVersion != FormatVersionV1 || !validUUID(v.ManifestID) || !timestamp(v.CreatedAt) || !ascii(v.GeneratorVersion, TextUTF8BytesV1) || !digest(v.BrewfileSourceDigest) || !ascii(v.Snapshot.ID, TextUTF8BytesV1) || uint64(len(v.Snapshot.TapCommit)) != TapCommitHexCharactersV1 || !hexLower(v.Snapshot.TapCommit) || len(v.Platforms) < 1 || uint64(len(v.Platforms)) > PlatformEntriesV1 || len(v.Formulae) < 1 || uint64(len(v.Formulae)) > FormulaEntriesV1 {
		return ErrInvalidProtocol
	}
	ps := map[string]bool{}
	for _, p := range v.Platforms {
		k := platformKey(p)
		if p.OS != "macos" || (p.Architecture != "arm64" && p.Architecture != "x86_64") || ps[k] {
			return ErrInvalidProtocol
		}
		ps[k] = true
	}
	ids := map[string]bool{}
	for _, f := range v.Formulae {
		if !identity(f.Identity) || !ascii(f.Version, TextUTF8BytesV1) || f.Revision > MaximumSafeIntegerV1 || ids[f.Identity] || uint64(len(f.Dependencies)) > DependencyEntriesPerFormulaV1 || uint64(len(f.Bottles)) > BottleEntriesPerFormulaV1 || len(f.Bottles) != len(ps) {
			return ErrInvalidProtocol
		}
		ids[f.Identity] = true
		deps := map[string]bool{}
		for _, d := range f.Dependencies {
			if !identity(d) || d == f.Identity || deps[d] {
				return ErrInvalidProtocol
			}
			deps[d] = true
		}
		bs := map[string]bool{}
		for _, b := range f.Bottles {
			k := b.OS + "/" + b.Architecture
			if !ps[k] || bs[k] || !ascii(b.Tag, TextUTF8BytesV1) || !digest(b.SHA256) {
				return ErrInvalidProtocol
			}
			bs[k] = true
		}
	}
	for _, f := range v.Formulae {
		for _, d := range f.Dependencies {
			if !ids[d] {
				return ErrInvalidProtocol
			}
		}
	}
	return nil
}
func validateReceipt(v ApplicationReceiptV1) error {
	if v.SchemaID != ReceiptSchemaIDV1 || v.ProtocolVersion != ProtocolVersionV1 || !validUUID(v.InstanceID) || !validUUID(v.DeviceID) || !validUUID(v.DeviceKeyID) || !validUUID(v.ReceiptID) || v.DeviceAuthorityVersion == 0 || v.DeviceAuthorityVersion > MaximumSafeIntegerV1 || v.EffectiveRevision == 0 || v.EffectiveRevision > MaximumSafeIntegerV1 || !digest(v.ManifestDigest) || !timestamp(v.OccurredAt) || v.Signature.Purpose != ReceiptPurposeV1 || v.Signature.Domain != ReceiptDomainV1 || v.Signature.Algorithm != ReceiptAlgorithmV1 {
		return ErrInvalidProtocol
	}
	if _, e := decodeCanonicalBase64URL(v.DeviceKeyFingerprint, DigestBytesV1, base64URL32PatternV1); e != nil {
		return ErrInvalidProtocol
	}
	if decoded, e := decodeCanonicalBase64URL(v.Signature.Value, SignatureBytesV1, base64URL64PatternV1); e != nil || !validP1363(decoded) {
		return ErrInvalidProtocol
	}
	if v.Outcome == OutcomeAppliedV1 {
		if v.Reason != nil {
			return ErrInvalidProtocol
		}
	} else if v.Outcome == OutcomeRefusedV1 || v.Outcome == OutcomeFailedV1 {
		if v.Reason == nil || !ascii(*v.Reason, ReasonUTF8BytesV1) {
			return ErrInvalidProtocol
		}
	} else {
		return ErrInvalidProtocol
	}
	return nil
}
func decodeClosed(raw []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return e
	}
	if _, e := d.Token(); !errors.Is(e, io.EOF) {
		return ErrInvalidProtocol
	}
	return nil
}
func strictJSON(raw []byte, maximumDepth, maximumNodes uint64) bool {
	if !utf8.Valid(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	nodes := uint64(0)
	if walk(d, 0, &nodes, maximumDepth, maximumNodes) != nil {
		return false
	}
	_, e := d.Token()
	return errors.Is(e, io.EOF)
}
func walk(d *json.Decoder, depth uint64, nodes *uint64, maximumDepth, maximumNodes uint64) error {
	*nodes = *nodes + 1
	if *nodes > maximumNodes {
		return ErrInvalidProtocol
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	q, ok := t.(json.Delim)
	if !ok {
		if number, isNumber := t.(json.Number); isNumber && !canonicalUnsigned(number.String()) {
			return ErrInvalidProtocol
		}
		return nil
	}
	if depth+1 > maximumDepth {
		return ErrInvalidProtocol
	}
	if q == '{' {
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return ErrInvalidProtocol
			}
			seen[s] = true
			if e = walk(d, depth+1, nodes, maximumDepth, maximumNodes); e != nil {
				return e
			}
		}
	} else if q == '[' {
		for d.More() {
			if e = walk(d, depth+1, nodes, maximumDepth, maximumNodes); e != nil {
				return e
			}
		}
	} else {
		return ErrInvalidProtocol
	}
	_, e = d.Token()
	return e
}
func frame(parts [][]byte) ([]byte, error) {
	var out bytes.Buffer
	for _, p := range parts {
		maximumFrameBytes := (uint64(1) << (FrameLengthBytesV1 * 8)) - 1
		if uint64(len(p)) > maximumFrameBytes {
			return nil, ErrInvalidProtocol
		}
		_ = binary.Write(&out, binary.BigEndian, uint16(len(p)))
		out.Write(p)
	}
	return out.Bytes(), nil
}
func uuidBytes(s string) ([]byte, error) {
	if !validUUID(s) {
		return nil, ErrInvalidProtocol
	}
	return hex.DecodeString(s[0:8] + s[9:13] + s[14:18] + s[19:23] + s[24:36])
}
func uint64Bytes(v uint64) []byte {
	b := make([]byte, UnsignedIntegerFrameBytesV1)
	binary.BigEndian.PutUint64(b, v)
	return b
}
func first(es ...error) error {
	for _, e := range es {
		if e != nil {
			return e
		}
	}
	return nil
}
func platformKey(p PlatformV1) string { return p.OS + "/" + p.Architecture }
func bottleKey(b BottleV1) string     { return b.OS + "/" + b.Architecture + "/" + b.Tag }
func digest(s string) bool            { return uint64(len(s)) == DigestBytesV1*2 && hexLower(s) }
func hexLower(s string) bool {
	for _, c := range []byte(s) {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func timestamp(s string) bool {
	_, e := time.Parse(time.RFC3339Nano, s)
	return timestampPatternV1.MatchString(s) && e == nil
}
func ascii(s string, max uint64) bool {
	if len(s) < 1 || uint64(len(s)) > max {
		return false
	}
	for _, c := range []byte(s) {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}
func identity(s string) bool {
	return ascii(s, PackageIdentityUTF8BytesV1) && packageIdentityPatternV1.MatchString(s)
}
func validUUID(s string) bool {
	return len(s) == 36 && s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-' && uint64(len(s[0:8]+s[9:13]+s[14:18]+s[19:23]+s[24:36])) == UUIDBytesV1*2 && hexLower(s[0:8]+s[9:13]+s[14:18]+s[19:23]+s[24:36])
}
func canonicalUnsigned(s string) bool {
	if s == "0" {
		return true
	}
	if s == "" || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}
func validP1363(raw []byte) bool {
	if uint64(len(raw)) != SignatureBytesV1 {
		return false
	}
	n := elliptic.P256().Params().N
	half := int(SignatureBytesV1 / 2)
	r := new(big.Int).SetBytes(raw[:half])
	s := new(big.Int).SetBytes(raw[half:])
	return r.Sign() > 0 && r.Cmp(n) < 0 && s.Sign() > 0 && s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) <= 0
}

func decodeCanonicalBase64URL(value string, expectedBytes uint64, pattern *regexp.Regexp) ([]byte, error) {
	if !pattern.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || uint64(len(decoded)) != expectedBytes || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

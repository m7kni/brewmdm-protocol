package licenceevidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid install candidate licence evidence")

var (
	uuidPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	identityPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$`)
)

func DecodeV1(raw []byte) (EvidenceV1, error) {
	if !validTransport(raw) || !evidenceShape(raw) {
		return EvidenceV1{}, ErrInvalidProtocol
	}
	var value EvidenceV1
	if json.Unmarshal(raw, &value) != nil || !validEvidence(value) {
		return EvidenceV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func validEvidence(value EvidenceV1) bool {
	if value.SchemaID != SchemaIDV1 || value.ProtocolVersion != 1 || !uuidPattern.MatchString(value.ObservationID) ||
		!validTime(value.CollectedAt) || !validPackage(value.Candidate) || len(value.Packages) == 0 ||
		len(value.Packages) > int(InstallCandidateLicenceV1PackageEvidenceEntries) {
		return false
	}
	seen := map[string]struct{}{}
	direct := 0
	for _, entry := range value.Packages {
		if !validPackage(entry.Package) || entry.ClosureDepth > InstallCandidateLicenceV1MaximumReportedClosureDepth {
			return false
		}
		key := string(entry.Package.Kind) + "\x00" + entry.Package.Identity
		if _, exists := seen[key]; exists {
			return false
		}
		seen[key] = struct{}{}
		if entry.Direct {
			direct++
			if entry.ClosureDepth != 0 || entry.Package != value.Candidate {
				return false
			}
		} else if entry.ClosureDepth == 0 {
			return false
		}
		if entry.LicenceExpression != nil && (*entry.LicenceExpression == "" || !utf8.ValidString(*entry.LicenceExpression) || uint64(len(*entry.LicenceExpression)) > InstallCandidateLicenceV1LicenceExpressionUTF8Bytes) {
			return false
		}
	}
	return direct == 1
}

func validPackage(value PackageReferenceV1) bool {
	return (value.Kind == PackageKindV1Formula || value.Kind == PackageKindV1Cask) &&
		uint64(len(value.Identity)) <= InstallCandidateLicenceV1PackageIdentityUTF8Bytes && identityPattern.MatchString(value.Identity)
}
func validTime(value string) bool { _, err := time.Parse(time.RFC3339Nano, value); return err == nil }

func evidenceShape(raw []byte) bool {
	object, ok := rawObject(raw, "schemaId", "protocolVersion", "observationId", "collectedAt", "candidate", "closureComplete", "packages")
	if !ok {
		return false
	}
	if _, ok := rawObject(object["candidate"], "kind", "identity"); !ok {
		return false
	}
	var packages []json.RawMessage
	if json.Unmarshal(object["packages"], &packages) != nil {
		return false
	}
	for _, entry := range packages {
		fields, ok := rawObject(entry, "package", "direct", "closureDepth", "licenceExpression")
		if !ok {
			return false
		}
		if _, ok := rawObject(fields["package"], "kind", "identity"); !ok {
			return false
		}
	}
	return true
}
func rawObject(raw []byte, fields ...string) (map[string]json.RawMessage, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(fields) {
		return nil, false
	}
	for _, field := range fields {
		if _, ok := object[field]; !ok {
			return nil, false
		}
	}
	return object, true
}
func validTransport(raw []byte) bool {
	if uint64(len(raw)) > InstallCandidateLicenceV1OuterIngressBytes || !utf8.Valid(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if walkJSON(decoder, 0, &nodes) != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}
func walkJSON(decoder *json.Decoder, parentDepth uint64, nodes *uint64) error {
	depth := parentDepth + 1
	if depth > InstallCandidateLicenceV1NestingDepth {
		return ErrInvalidProtocol
	}
	*nodes++
	if *nodes > InstallCandidateLicenceV1AggregateJsonNodes {
		return ErrInvalidProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalidProtocol
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return ErrInvalidProtocol
			}
			key, ok := keyToken.(string)
			if !ok {
				return ErrInvalidProtocol
			}
			if _, exists := seen[key]; exists {
				return ErrInvalidProtocol
			}
			seen[key] = struct{}{}
			if walkJSON(decoder, depth, nodes) != nil {
				return ErrInvalidProtocol
			}
		}
	case '[':
		for decoder.More() {
			if walkJSON(decoder, depth, nodes) != nil {
				return ErrInvalidProtocol
			}
		}
	default:
		return ErrInvalidProtocol
	}
	if _, err := decoder.Token(); err != nil {
		return ErrInvalidProtocol
	}
	return nil
}

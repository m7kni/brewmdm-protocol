package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	catalogue "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

// DecodeHomebrewInventorySnapshotV2 is the strict wire-ingress entry point.
func DecodeHomebrewInventorySnapshotV2(raw []byte) (HomebrewInventorySnapshotV2, error) {
	var value HomebrewInventorySnapshotV2
	if uint64(len(raw)) > HomebrewInventorySnapshotV2IngressBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) {
		return value, ErrInvalidProtocol
	}
	p := jsonPreflight{raw: raw, maximumNodes: homebrewInventoryAggregateJSONNodes, maximumDepth: homebrewInventoryNestingDepth}
	if p.run() != nil || requireHomebrewSnapshotV2Shape(raw) != nil {
		return value, ErrInvalidProtocol
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&value) != nil || d.Decode(new(any)) == nil {
		return HomebrewInventorySnapshotV2{}, ErrInvalidProtocol
	}
	if err := VerifyHomebrewInventorySnapshotV2(value); err != nil {
		return HomebrewInventorySnapshotV2{}, err
	}
	return value, nil
}

func VerifyHomebrewInventorySnapshotV2(value HomebrewInventorySnapshotV2) error {
	if !validInventoryMetadata(value.CollectedAt, value.AgentVersion, value.SourceVersions) || !validEndpointUpdateVariant(value.EndpointUpdateVariant) || !validDigest(value.ContentHash) {
		return ErrInvalidProtocol
	}
	hash, err := HashHomebrewInventoryContentV2(value.Content)
	if err != nil || hash != value.ContentHash {
		return ErrInvalidProtocol
	}
	return nil
}
func validEndpointUpdateVariant(value EndpointUpdateVariantV1) bool {
	return value == EndpointUpdateVariantV1Test || value == EndpointUpdateVariantV1Production
}
func HashHomebrewInventoryContentV2(value HomebrewInventoryContentV2) (string, error) {
	raw, err := CanonicalizeHomebrewInventoryContentV2(value)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return encodeBase64URL(sum[:]), nil
}
func CanonicalizeHomebrewInventoryContentV2(value HomebrewInventoryContentV2) ([]byte, error) {
	if err := ValidateHomebrewInventoryContentV2(value); err != nil {
		return nil, err
	}
	// Maps deliberately give UTF-8 key order; SetEscapeHTML preserves the protocol's scalar bytes.
	b, _ := json.Marshal(value)
	var generic any
	if json.Unmarshal(b, &generic) != nil {
		return nil, ErrInvalidProtocol
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	if e.Encode(generic) != nil {
		return nil, ErrInvalidProtocol
	}
	raw := bytes.TrimSuffix(out.Bytes(), []byte{'\n'})
	if uint64(len(raw)) > homebrewInventoryCanonicalContentBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
func ValidateHomebrewInventoryContentV2(v HomebrewInventoryContentV2) error {
	if v.HashRevision != homebrewInventoryHashRevisionV2 || v.Outdated.SourceFormat != "homebrew-outdated-json-v2" || !validContentV1(v.Installed) || !validCatalogueMetadata(v.CatalogueMetadata) {
		return ErrInvalidProtocol
	}
	if len(v.Installed.Formulae)+len(v.Installed.Casks) > int(homebrewInventoryPackageRecords) {
		return ErrInvalidProtocol
	}
	return reconcileOutdated(v)
}

var catalogueIdentityV2 = regexp.MustCompile("^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$")
var catalogueBottleTagV2 = regexp.MustCompile("^[a-z0-9]+(?:_[a-z0-9]+)*$")

// catalogueBottleTagFitsV2 reports whether a well-formed tag names a bottle that the platform and
// architecture can pour. A macOS release name is not checked against a list, so a new release needs
// no protocol change.
func catalogueBottleTagFitsV2(tag, platform, architecture string) bool {
	switch {
	case tag == "all":
		return true
	case platform == "linux":
		return tag == architecture+"_linux"
	default:
		return architecture == "arm64" && strings.HasPrefix(tag, "arm64_") && tag != "arm64_linux"
	}
}

func validCatalogueMetadata(records []HomebrewInventoryCatalogueMetadataEntryV2) bool {
	if len(records) > int(homebrewInventoryPackageRecords) {
		return false
	}
	previous := ""
	for _, record := range records {
		if !validAvailability(record.Kind, record.Availability) {
			return false
		}
		if (record.Kind != HomebrewInventoryPackageKindV1Formula && record.Kind != HomebrewInventoryPackageKindV1Cask) || !catalogueIdentityV2.MatchString(record.Identity) || uint64(len(record.Identity)) > 229 || !catalogueTextV2(record.DisplayName, catalogue.CatalogueV1DisplayNameUTF8BytesMaximum) || !catalogueOptionalTextV2(record.Description, catalogue.CatalogueV1DescriptionUTF8BytesMaximum) || !catalogueOptionalTextV2(record.Homepage, catalogue.CatalogueV1HomepageUTF8BytesMaximum) || !catalogueOptionalTextV2(record.AvailableVersion, catalogue.CatalogueV1AvailableVersionUTF8BytesMaximum) {
			return false
		}
		order := string(record.Kind) + "\x00" + record.Identity
		if order <= previous {
			return false
		}
		previous = order
	}
	return true
}
func validAvailability(kind HomebrewInventoryPackageKindV1, value HomebrewInventoryCatalogueAvailabilityV2) bool {
	if (value.Platform != "macos" && value.Platform != "linux") || (value.Architecture != "arm64" && value.Architecture != "x86_64") || (value.Status != "bottle" && value.Status != "no-bottle" && value.Status != "hard-refused") {
		return false
	}
	if value.BottleTag != nil && (uint64(len(*value.BottleTag)) > homebrewInventoryBottleTagASCIIBytes || !catalogueBottleTagV2.MatchString(*value.BottleTag)) {
		return false
	}
	if value.BottleTag != nil && !catalogueBottleTagFitsV2(*value.BottleTag, value.Platform, value.Architecture) {
		return false
	}
	if (value.Status == "bottle") != (value.BottleTag != nil) {
		return false
	}
	if value.Status == "hard-refused" {
		return kind == HomebrewInventoryPackageKindV1Cask && value.Platform == "linux" && value.BottleTag == nil
	}
	return !(kind == HomebrewInventoryPackageKindV1Cask && value.Platform == "linux")
}
func catalogueTextV2(value string, maximum uint64) bool {
	return value != "" && utf8.ValidString(value) && uint64(len(value)) <= maximum
}
func catalogueOptionalTextV2(value *string, maximum uint64) bool {
	return value == nil || catalogueTextV2(*value, maximum)
}
func reconcileOutdated(v HomebrewInventoryContentV2) error {
	formulae, casks := v.Installed.Formulae, v.Installed.Casks
	if !validOutdatedList(v.Outdated.Formulae, "formula") || !validOutdatedList(v.Outdated.Casks, "cask") {
		return ErrInvalidProtocol
	}
	for _, r := range v.Outdated.Formulae {
		found := false
		for _, f := range formulae {
			if sameIdentity(r.Identity, f.Identity) {
				found = true
				if !f.Outdated || !sameStrings(r.InstalledVersions, versions(f.Installed)) || r.Pinned != f.Pinned || (r.Pinned && !containsString(r.InstalledVersions, *r.PinnedVersion)) {
					return ErrInvalidProtocol
				}
				break
			}
		}
		if !found {
			return ErrInvalidProtocol
		}
	}
	for _, r := range v.Outdated.Casks {
		found := false
		for _, c := range casks {
			if sameIdentity(r.Identity, c.Identity) {
				found = true
				if !c.Outdated || len(r.InstalledVersions) != 1 || r.InstalledVersions[0] != c.InstalledVersion || r.Pinned != c.Pinned || !samePtr(r.PinnedVersion, c.PinnedVersion) {
					return ErrInvalidProtocol
				}
				break
			}
		}
		if !found {
			return ErrInvalidProtocol
		}
	}
	for _, f := range formulae {
		if f.Outdated != hasIdentity(v.Outdated.Formulae, f.Identity) {
			return ErrInvalidProtocol
		}
	}
	for _, c := range casks {
		if c.Outdated != hasIdentity(v.Outdated.Casks, c.Identity) {
			return ErrInvalidProtocol
		}
	}
	return nil
}
func validContentV1(v HomebrewInventoryContentV1) bool {
	if v.HashRevision != homebrewInventoryHashRevisionV1 || v.SourceFormat != "homebrew-info-json-v2" {
		return false
	}
	total := 0
	for i, f := range v.Formulae {
		total += len(f.Installed)
		if !validInventoryIdentity(f.Identity, "formula") || len(f.Installed) == 0 || len(f.Installed) > int(homebrewInventoryInstalledVersionsPerFormula) || (i > 0 && compareIdentity(v.Formulae[i-1].Identity, f.Identity) >= 0) {
			return false
		}
		for j, x := range f.Installed {
			if !validText(x.Version) || (j > 0 && compareText(f.Installed[j-1].Version, x.Version) >= 0) {
				return false
			}
		}
		if f.LicenseTruncated && f.License != nil {
			return false
		}
		if f.License != nil && (!validScalarText(*f.License) || uint64(len(*f.License)) > homebrewInventoryLicenseExpressionUTF8Bytes) {
			return false
		}
		if f.LinkedVersion != nil && !containsString(versions(f.Installed), *f.LinkedVersion) {
			return false
		}
	}
	if total > int(homebrewInventoryInstalledVersionRecords) {
		return false
	}
	for i, c := range v.Casks {
		if !validInventoryIdentity(c.Identity, "cask") || !validText(c.InstalledVersion) || (c.PinnedVersion != nil && !validText(*c.PinnedVersion)) || c.Pinned != (c.PinnedVersion != nil) || (i > 0 && compareIdentity(v.Casks[i-1].Identity, c.Identity) >= 0) {
			return false
		}
	}
	return true
}
func validOutdatedList(r []HomebrewInventoryOutdatedRecordV2, kind string) bool {
	for i, x := range r {
		if !validInventoryIdentity(x.Identity, kind) || !validText(x.CurrentVersion) || len(x.InstalledVersions) == 0 || (x.PinnedVersion != nil && !validText(*x.PinnedVersion)) || x.Pinned != (x.PinnedVersion != nil) || (i > 0 && compareIdentity(r[i-1].Identity, x.Identity) >= 0) {
			return false
		}
		for j, s := range x.InstalledVersions {
			if !validText(s) || (j > 0 && compareText(x.InstalledVersions[j-1], s) >= 0) {
				return false
			}
		}
	}
	return true
}
func validInventoryMetadata(t, a string, s HomebrewInventorySourceVersionsV1) bool {
	_, e := time.Parse("2006-01-02T15:04:05.000Z", t)
	return e == nil && len(t) == len("2006-01-02T15:04:05.000Z") && validText(a) && validToken(s.HomebrewVersion) && (s.WorkbrewVersion == nil || validToken(*s.WorkbrewVersion))
}
func validInventoryIdentity(i HomebrewInventoryIdentityV1, k string) bool {
	return string(i.Kind) == k && validText(i.Token) && !strings.Contains(i.Token, "/") && (i.Tap == nil || (validText(*i.Tap) && len(strings.Split(*i.Tap, "/")) == 2 && !strings.HasPrefix(*i.Tap, "/") && !strings.HasSuffix(*i.Tap, "/")))
}
func validText(s string) bool {
	if s == "" || uint64(len(s)) > homebrewInventoryStringUTF8Bytes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return utf8.ValidString(s)
}
func validScalarText(s string) bool {
	if uint64(len(s)) > homebrewInventoryStringUTF8Bytes {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || (r >= 0x7f && r <= 0x9f) {
			return false
		}
	}
	return utf8.ValidString(s)
}
func validToken(s string) bool    { return validText(s) && strings.IndexFunc(s, unicode.IsSpace) < 0 }
func compareText(a, b string) int { return bytes.Compare([]byte(a), []byte(b)) }
func compareIdentity(a, b HomebrewInventoryIdentityV1) int {
	if a.Tap == nil && b.Tap != nil {
		return -1
	}
	if a.Tap != nil && b.Tap == nil {
		return 1
	}
	if a.Tap != nil {
		if n := compareText(*a.Tap, *b.Tap); n != 0 {
			return n
		}
	}
	return compareText(a.Token, b.Token)
}
func sameIdentity(a, b HomebrewInventoryIdentityV1) bool {
	return a.Kind == b.Kind && a.Token == b.Token && samePtr(a.Tap, b.Tap)
}
func samePtr(a, b *string) bool { return (a == nil && b == nil) || (a != nil && b != nil && *a == *b) }
func hasIdentity(r []HomebrewInventoryOutdatedRecordV2, i HomebrewInventoryIdentityV1) bool {
	for _, x := range r {
		if sameIdentity(x.Identity, i) {
			return true
		}
	}
	return false
}
func versions(v []HomebrewInventoryInstalledVersionV1) []string {
	r := make([]string, len(v))
	for i, x := range v {
		r[i] = x.Version
	}
	return r
}
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
func containsString(a []string, s string) bool {
	for _, x := range a {
		if x == s {
			return true
		}
	}
	return false
}
func validDigest(s string) bool { _, e := decodeBase64URL32(s); return e == nil }
func requireHomebrewSnapshotV2Shape(raw []byte) error {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil || !exactRawKeys(o, "collectedAt", "agentVersion", "endpointUpdateVariant", "sourceVersions", "content", "contentHash") {
		return ErrInvalidProtocol
	}
	if err := requireExactObject(o["sourceVersions"], "homebrewVersion", "workbrewVersion"); err != nil {
		return err
	}
	var c map[string]json.RawMessage
	if json.Unmarshal(o["content"], &c) != nil || !exactRawKeys(c, "hashRevision", "installed", "outdated", "catalogueMetadata") {
		return ErrInvalidProtocol
	}
	if err := requireHomebrewContentV1Shape(c["installed"]); err != nil {
		return err
	}
	var q map[string]json.RawMessage
	if json.Unmarshal(c["outdated"], &q) != nil || !exactRawKeys(q, "sourceFormat", "formulae", "casks") {
		return ErrInvalidProtocol
	}
	for _, key := range []string{"formulae", "casks"} {
		if err := requireOutdatedRecordsShape(q[key]); err != nil {
			return err
		}
	}
	if err := requireCatalogueMetadataShape(c["catalogueMetadata"]); err != nil {
		return err
	}
	return nil
}

func requireCatalogueMetadataShape(raw json.RawMessage) error {
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil || values == nil {
		return ErrInvalidProtocol
	}
	for _, value := range values {
		var entry map[string]json.RawMessage
		if json.Unmarshal(value, &entry) != nil || !exactRawKeys(entry, "kind", "identity", "displayName", "description", "homepage", "availableVersion", "availability") {
			return ErrInvalidProtocol
		}
		if err := requireExactObject(entry["availability"], "platform", "architecture", "status", "bottleTag"); err != nil {
			return err
		}
	}
	return nil
}

func requireHomebrewContentV1Shape(raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "hashRevision", "sourceFormat", "formulae", "casks") {
		return ErrInvalidProtocol
	}
	for _, key := range []string{"formulae", "casks"} {
		var values []json.RawMessage
		if json.Unmarshal(object[key], &values) != nil {
			return ErrInvalidProtocol
		}
		for _, value := range values {
			if key == "formulae" {
				if err := requireFormulaShape(value); err != nil {
					return err
				}
			} else if err := requireCaskShape(value); err != nil {
				return err
			}
		}
	}
	return nil
}
func requireFormulaShape(raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "identity", "installed", "linkedVersion", "kegOnly", "pinned", "outdated", "license", "licenseTruncated") {
		return ErrInvalidProtocol
	}
	if err := requireIdentityShape(object["identity"]); err != nil {
		return err
	}
	var licenseTruncated any
	if json.Unmarshal(object["licenseTruncated"], &licenseTruncated) != nil {
		return ErrInvalidProtocol
	}
	if _, ok := licenseTruncated.(bool); !ok {
		return ErrInvalidProtocol
	}
	var installed []json.RawMessage
	if json.Unmarshal(object["installed"], &installed) != nil {
		return ErrInvalidProtocol
	}
	for _, value := range installed {
		if err := requireExactObject(value, "version", "installedOnRequest"); err != nil {
			return err
		}
	}
	return nil
}
func requireCaskShape(raw json.RawMessage) error {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "identity", "installedVersion", "pinned", "pinnedVersion", "autoUpdates", "outdated") {
		return ErrInvalidProtocol
	}
	return requireIdentityShape(object["identity"])
}
func requireOutdatedRecordsShape(raw json.RawMessage) error {
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return ErrInvalidProtocol
	}
	for _, value := range values {
		var object map[string]json.RawMessage
		if json.Unmarshal(value, &object) != nil || !exactRawKeys(object, "identity", "installedVersions", "currentVersion", "pinned", "pinnedVersion") {
			return ErrInvalidProtocol
		}
		if err := requireIdentityShape(object["identity"]); err != nil {
			return err
		}
	}
	return nil
}
func requireIdentityShape(raw json.RawMessage) error {
	return requireExactObject(raw, "kind", "tap", "token")
}
func requireExactObject(raw json.RawMessage, keys ...string) error {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, keys...) {
		return ErrInvalidProtocol
	}
	return nil
}

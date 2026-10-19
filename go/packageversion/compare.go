package packageversion

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// ComparePackageVersionsV1 compares supported version text, not package identity
// or installation eligibility. Incomparable results never prove admission.
// Normalization is local to comparison; callers must preserve original authority.
func ComparePackageVersionsV1(kind, left, right string) ComparisonV1 {
	if kind != "formula" && kind != "cask" {
		return incomparable(ReasonUnknownKindV1)
	}
	// Validate both operands before applying any lower-priority pair reason.
	if invalidText(left) || invalidText(right) {
		return incomparable(ReasonInvalidTextV1)
	}
	if uint64(len(left)) > ComparisonTextUtf8BytesV1 || uint64(len(right)) > ComparisonTextUtf8BytesV1 {
		return incomparable(ReasonVersionTooLongV1)
	}
	if floating(left) || floating(right) {
		return incomparable(ReasonFloatingVersionV1)
	}
	lc, lr, lok := parseVersion(kind, left)
	rc, rr, rok := parseVersion(kind, right)
	if !lok || !rok {
		return incomparable(ReasonUnsupportedSyntaxV1)
	}
	maximum := strconv.FormatUint(MaximumFormulaRevisionV1, 10)
	if compareDecimal(lr, maximum) > 0 || compareDecimal(rr, maximum) > 0 {
		return incomparable(ReasonRevisionOutOfRangeV1)
	}
	for i := 0; i < len(lc) || i < len(rc); i++ {
		l, r := "", ""
		if i < len(lc) {
			l = lc[i]
		}
		if i < len(rc) {
			r = rc[i]
		}
		if c := compareDecimal(l, r); c != 0 {
			return ordered(c)
		}
	}
	return ordered(compareDecimal(lr, rr))
}

// ComparePackageVersionBytesV1 validates original UTF-8 without replacement or
// BOM stripping. It never mutates the supplied bytes.
func ComparePackageVersionBytesV1(kind string, left, right []byte) ComparisonV1 {
	if kind != "formula" && kind != "cask" {
		return incomparable(ReasonUnknownKindV1)
	}
	if !utf8.Valid(left) || !utf8.Valid(right) {
		return incomparable(ReasonInvalidTextV1)
	}
	return ComparePackageVersionsV1(kind, string(left), string(right))
}

func incomparable(reason ReasonV1) ComparisonV1 {
	return ComparisonV1{Relation: RelationIncomparableV1, Reason: reason}
}

func ordered(c int) ComparisonV1 {
	if c < 0 {
		return ComparisonV1{Relation: RelationLessV1}
	}
	if c > 0 {
		return ComparisonV1{Relation: RelationGreaterV1}
	}
	return ComparisonV1{Relation: RelationEqualV1}
}

func invalidText(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) {
			return true
		}
	}
	return false
}

func floating(s string) bool {
	return s == "latest" || s == "HEAD" || strings.HasPrefix(s, "HEAD-")
}

// parseVersion returns significant decimal digit strings, with zero represented
// by the empty string. No component's numeric magnitude is converted to an int.
func parseVersion(kind, s string) (core []string, revision string, ok bool) {
	if kind == "formula" {
		if i := strings.IndexByte(s, '_'); i >= 0 {
			if !decimal(s[i+1:]) {
				return nil, "", false
			}
			revision = strings.TrimLeft(s[i+1:], "0")
			s = s[:i]
		}
	}
	core = strings.Split(s, ".")
	for i, part := range core {
		if !decimal(part) {
			return nil, "", false
		}
		core[i] = strings.TrimLeft(part, "0")
	}
	return core, revision, true
}

func decimal(s string) bool {
	if s == "" {
		return false
	}
	for i := range s {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func compareDecimal(left, right string) int {
	// Compare significant decimal digit counts before their ASCII spelling.
	if len(left) < len(right) {
		return -1
	}
	if len(left) > len(right) {
		return 1
	}
	return strings.Compare(left, right)
}

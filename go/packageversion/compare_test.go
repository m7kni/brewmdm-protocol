package packageversion

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
)

func loadJSON(t *testing.T, path string, target any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, target); err != nil {
		t.Fatal(err)
	}
}

func assertComparison(t *testing.T, got, want ComparisonV1) {
	t.Helper()
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func reversed(c ComparisonV1) ComparisonV1 {
	if c.Relation == RelationLessV1 {
		c.Relation = RelationGreaterV1
	} else if c.Relation == RelationGreaterV1 {
		c.Relation = RelationLessV1
	}
	return c
}

// Execute the authoritative descriptors through both real public boundaries.
func TestComparisonFixtures(t *testing.T) {
	var text struct {
		Cases []struct {
			ID, Kind, Left, Right string
			Relation              RelationV1
			Reason                ReasonV1
		}
	}
	loadJSON(t, "../../vectors/comparison/package-version-order-v1.json", &text)
	if len(text.Cases) == 0 {
		t.Fatal("empty string fixture set")
	}
	for _, c := range text.Cases {
		t.Run(c.ID, func(t *testing.T) {
			want := ComparisonV1{c.Relation, c.Reason}
			assertComparison(t, ComparePackageVersionsV1(c.Kind, c.Left, c.Right), want)
			assertComparison(t, ComparePackageVersionBytesV1(c.Kind, []byte(c.Left), []byte(c.Right)), want)
		})
	}
	var raw struct {
		Cases []struct {
			ID, Kind, LeftHex, RightHex string
			Relation                    RelationV1
			Reason                      ReasonV1
		}
	}
	loadJSON(t, "../../vectors/comparison/package-version-order-bytes-v1.json", &raw)
	if len(raw.Cases) == 0 {
		t.Fatal("empty raw fixture set")
	}
	for _, c := range raw.Cases {
		t.Run("raw/"+c.ID, func(t *testing.T) {
			left, err := hex.DecodeString(c.LeftHex)
			if err != nil {
				t.Fatal(err)
			}
			right, err := hex.DecodeString(c.RightHex)
			if err != nil {
				t.Fatal(err)
			}
			beforeL, beforeR := bytes.Clone(left), bytes.Clone(right)
			want := ComparisonV1{c.Relation, c.Reason}
			assertComparison(t, ComparePackageVersionBytesV1(c.Kind, left, right), want)
			assertComparison(t, ComparePackageVersionBytesV1(c.Kind, right, left), reversed(want))
			// Go strings can themselves hold malformed UTF-8; that API must refuse too.
			assertComparison(t, ComparePackageVersionsV1(c.Kind, string(left), string(right)), want)
			if !bytes.Equal(left, beforeL) || !bytes.Equal(right, beforeR) {
				t.Fatal("byte adapter rewrote operands")
			}
		})
	}
	t.Logf("loaded %d string and %d raw descriptors", len(text.Cases), len(raw.Cases))
}

func TestRegistryBoundariesAndPairPriority(t *testing.T) {
	var limits struct {
		ComparisonTextUtf8Bytes int    `json:"comparisonTextUtf8Bytes"`
		MaximumFormulaRevision  uint64 `json:"maximumFormulaRevision"`
	}
	loadJSON(t, "../../schema/package-version-order-limits.v1.json", &limits)
	bound := limits.ComparisonTextUtf8Bytes
	if bound <= 0 || limits.MaximumFormulaRevision == 0 {
		t.Fatal("missing registry limits")
	}
	maxRevision := new(big.Int).SetUint64(limits.MaximumFormulaRevision)
	overRevision := new(big.Int).Add(maxRevision, big.NewInt(1)).String()
	max := maxRevision.String()
	exact := strings.Repeat("9", bound)
	over := exact + "9"
	for _, kind := range []string{"formula", "cask"} {
		assertComparison(t, ComparePackageVersionsV1(kind, exact, exact), ComparisonV1{RelationEqualV1, ReasonNoneV1})
		assertComparison(t, ComparePackageVersionBytesV1(kind, []byte(over), []byte("1")), incomparable(ReasonVersionTooLongV1))
		// Actual UTF-8 byte boundaries, not a scalar-count proxy.
		multi := "é" + strings.Repeat("1", bound-len("é"))
		assertComparison(t, ComparePackageVersionBytesV1(kind, []byte(multi), []byte("1")), incomparable(ReasonUnsupportedSyntaxV1))
		assertComparison(t, ComparePackageVersionBytesV1(kind, []byte(multi+"1"), []byte("1")), incomparable(ReasonVersionTooLongV1))
	}
	assertComparison(t, ComparePackageVersionsV1("formula", "1_"+max, "1_0"+max), ComparisonV1{RelationEqualV1, ReasonNoneV1})
	assertComparison(t, ComparePackageVersionsV1("formula", "1_"+overRevision, "2"), incomparable(ReasonRevisionOutOfRangeV1))
	assertComparison(t, ComparePackageVersionsV1("formula", "1_000"+overRevision, "2"), incomparable(ReasonRevisionOutOfRangeV1))
	// Revision leading zeroes still consume bytes, but do not consume range.
	zeroPadded := "1_" + strings.Repeat("0", bound-2-len(max)) + max
	assertComparison(t, ComparePackageVersionsV1("formula", zeroPadded, "1_"+max), ComparisonV1{RelationEqualV1, ReasonNoneV1})
	assertComparison(t, ComparePackageVersionsV1("formula", zeroPadded+"0", "1"), incomparable(ReasonVersionTooLongV1))

	// Every priority collision is exercised in both operand positions.
	stages := []struct {
		text   string
		reason ReasonV1
	}{
		{over + "\x00", ReasonInvalidTextV1},
		{over, ReasonVersionTooLongV1},
		{"HEAD-not-a-version", ReasonFloatingVersionV1},
		{"1_1_1", ReasonUnsupportedSyntaxV1},
		{"1_" + overRevision, ReasonRevisionOutOfRangeV1},
	}
	for i, left := range stages {
		for _, right := range stages[i:] {
			want := incomparable(left.reason)
			assertComparison(t, ComparePackageVersionsV1("formula", left.text, right.text), want)
			assertComparison(t, ComparePackageVersionsV1("formula", right.text, left.text), want)
			assertComparison(t, ComparePackageVersionBytesV1("alien", []byte(left.text), []byte(right.text)), incomparable(ReasonUnknownKindV1))
		}
	}
	for _, control := range []string{"\x00", "\x1f", "\x7f", "\u0085", "\u009f"} {
		assertComparison(t, ComparePackageVersionsV1("formula", control, over), incomparable(ReasonInvalidTextV1))
	}
	for _, nonControl := range []string{"\u00a0", "\u200b", "\u2028", "\ufeff", "\ufffd", "😀"} {
		assertComparison(t, ComparePackageVersionsV1("formula", nonControl, "1"), incomparable(ReasonUnsupportedSyntaxV1))
	}
}

// Coordinates and their oracle are independent of the parser: big integers
// supply expected numeric order, while spelling adds leading/trailing zeroes.
func TestCoordinateSpellingOrderLaws(t *testing.T) {
	type coordinate struct {
		core     []*big.Int
		revision int64
	}
	rng := rand.New(rand.NewSource(188))
	coordinates := []coordinate{
		{[]*big.Int{big.NewInt(2)}, 0},
		{[]*big.Int{big.NewInt(10)}, 0},
		{[]*big.Int{big.NewInt(1), big.NewInt(2)}, 0},
		{[]*big.Int{big.NewInt(1), big.NewInt(2), big.NewInt(0)}, 0},
		{[]*big.Int{big.NewInt(1)}, 1},
		{[]*big.Int{big.NewInt(1)}, 2},
	}
	// Adjacent values beyond float precision and uint64 are not interchangeable.
	for _, s := range []string{"9007199254740992", "9007199254740993", "18446744073709551616", "18446744073709551617"} {
		n, _ := new(big.Int).SetString(s, 10)
		coordinates = append(coordinates, coordinate{[]*big.Int{n}, 0})
	}
	for n := 0; n < 24; n++ {
		c := coordinate{revision: int64(rng.Intn(4))}
		for j := 0; j < 1+rng.Intn(4); j++ {
			v := new(big.Int).Rand(rng, new(big.Int).Lsh(big.NewInt(1), 128))
			if rng.Intn(3) == 0 {
				v.SetInt64(0)
			}
			c.core = append(c.core, v)
		}
		coordinates = append(coordinates, c)
	}
	oracle := func(a, b coordinate, kind string) int {
		for i := 0; i < len(a.core) || i < len(b.core); i++ {
			l, r := new(big.Int), new(big.Int)
			if i < len(a.core) {
				l = a.core[i]
			}
			if i < len(b.core) {
				r = b.core[i]
			}
			if c := l.Cmp(r); c != 0 {
				return c
			}
		}
		if kind == "formula" {
			return new(big.Int).SetInt64(a.revision).Cmp(big.NewInt(b.revision))
		}
		return 0
	}
	spell := func(c coordinate, kind string, variant int) string {
		parts := make([]string, len(c.core))
		for i, n := range c.core {
			parts[i] = strings.Repeat("0", variant) + n.String()
		}
		s := strings.Join(parts, ".") + strings.Repeat(".0", variant)
		if kind == "formula" && (c.revision != 0 || variant != 0) {
			s += "_" + strings.Repeat("0", variant) + strconv.FormatInt(c.revision, 10)
		}
		return s
	}
	expect := func(c int) ComparisonV1 {
		switch {
		case c < 0:
			return ComparisonV1{RelationLessV1, ReasonNoneV1}
		case c > 0:
			return ComparisonV1{RelationGreaterV1, ReasonNoneV1}
		default:
			return ComparisonV1{RelationEqualV1, ReasonNoneV1}
		}
	}
	for _, kind := range []string{"formula", "cask"} {
		for i, a := range coordinates {
			for j, b := range coordinates {
				want := expect(oracle(a, b, kind))
				for variant := 0; variant < 3; variant++ {
					left, right := spell(a, kind, variant), spell(b, kind, 2-variant)
					t.Run(fmt.Sprintf("%s/%d/%d/%d", kind, i, j, variant), func(t *testing.T) {
						assertComparison(t, ComparePackageVersionsV1(kind, left, right), want)
						assertComparison(t, ComparePackageVersionsV1(kind, right, left), reversed(want))
					})
				}
				for _, c := range coordinates {
					if oracle(a, b, kind) <= 0 && oracle(b, c, kind) <= 0 {
						got := ComparePackageVersionsV1(kind, spell(a, kind, 0), spell(c, kind, 1))
						if got.Relation != RelationLessV1 && got.Relation != RelationEqualV1 {
							t.Fatalf("transitivity: %+v", got)
						}
					}
				}
			}
		}
	}
}

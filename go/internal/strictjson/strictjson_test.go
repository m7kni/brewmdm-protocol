package strictjson

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPreflightGrammar(t *testing.T) {
	rules := Preflight{MaximumDepth: 8, MaximumNodes: 64}
	accepted := []string{
		" {\"a\" : [1, -0.5e+2, true, false, null, \"x\"]}\r\n\t",
		"{}", "[]", "0", "-0", "1E-2",
		`"\"\\\/\b\f\n\r\t"`,
		`"\u0061\ud83d\ude00"`,
		`"\\ud800"`,
		`{"a":{"b":1},"b":{"b":2}}`,
	}
	refused := []string{
		"", " ", "-", "01", "+1", "1.", ".5", "1e", "1 2", "tru", "truex",
		"[1,]", "[1", "[1}", `{"a"}`, `{"a":1,}`, `{a:1}`, `{"a":1`,
		`"a`, "\"\n\"", `"\x"`, `"\`, `"\u12"`, `"\u12g4"`,
		`"\ud800"`, `"\ud800x"`, `"\ud800\n"`, `"\ud800\u0061"`,
		`"\ud800\ud800"`, `"\ud800\u"`, `"\udc00"`,
		`{"a":1,"a":2}`, `{"a":1,"\u0061":2}`,
		"\xef\xbb\xbf{}",
	}
	for _, raw := range accepted {
		if !rules.Valid([]byte(raw)) {
			t.Errorf("refused %q", raw)
		}
	}
	for _, raw := range refused {
		if rules.Valid([]byte(raw)) {
			t.Errorf("accepted %q", raw)
		}
	}
}

func TestPreflightOptions(t *testing.T) {
	escapedName := []byte(`{"\u0061":"\u0061"}`)
	if !(Preflight{MaximumDepth: 1, MaximumNodes: 2}).Valid(escapedName) {
		t.Error("refused an escaped member name without PlainMemberNames")
	}
	plain := Preflight{MaximumDepth: 1, MaximumNodes: 2, PlainMemberNames: true}
	if plain.Valid(escapedName) {
		t.Error("accepted an escaped member name with PlainMemberNames")
	}
	if !plain.Valid([]byte(`{"a":"\u0061"}`)) {
		t.Error("PlainMemberNames refused an escaped value")
	}
	canonical := Preflight{MaximumDepth: 1, MaximumNodes: 2, CanonicalUnsignedNumbers: true}
	for number, want := range map[string]bool{
		"0": true, "1": true, "18446744073709551616": true,
		"-0": false, "-1": false, "01": false, "1.0": false, "0.5": false, "1e2": false, "0e0": false, "0-1": false,
	} {
		for _, raw := range []string{number, "[" + number + "]", `{"n":` + number + "}"} {
			if got := canonical.Valid([]byte(raw)); got != want {
				t.Errorf("canonical Valid(%q) = %t, want %t", raw, got, want)
			}
		}
	}
}

func TestLimits(t *testing.T) {
	nested := func(depth int, inner string) []byte {
		return []byte(strings.Repeat("[", depth) + inner + strings.Repeat("]", depth))
	}
	for _, test := range []struct {
		name         string
		raw          []byte
		depth, nodes uint64
		// The result when only containers have a depth, and when scalars do too.
		containers, scalars bool
	}{
		{"scalar root", []byte("0"), 1, 1, true, true},
		{"scalar root at depth zero", []byte("0"), 0, 1, true, false},
		{"zero nodes", []byte("0"), 1, 0, false, false},
		{"empty container at the depth limit", nested(3, ""), 3, 8, true, true},
		{"scalar in a container at the depth limit", nested(3, "0"), 3, 8, true, false},
		{"container over the depth limit", nested(4, ""), 3, 8, false, false},
		{"nodes at the limit", []byte(`{"a":[0,1],"b":2}`), 8, 5, true, true},
		{"nodes over the limit", []byte(`{"a":[0,1],"b":2}`), 8, 4, false, false},
	} {
		if got := (Preflight{MaximumDepth: test.depth, MaximumNodes: test.nodes}).Valid(test.raw); got != test.containers {
			t.Errorf("%s: Preflight = %t, want %t", test.name, got, test.containers)
		}
		rules := Tokens{MaximumDepth: test.depth, MaximumNodes: test.nodes}
		if got := rules.Valid(test.raw); got != test.containers {
			t.Errorf("%s: Tokens = %t, want %t", test.name, got, test.containers)
		}
		rules.ScalarsHaveDepth = true
		if got := rules.Valid(test.raw); got != test.scalars {
			t.Errorf("%s: Tokens with ScalarsHaveDepth = %t, want %t", test.name, got, test.scalars)
		}
	}
}

func TestTokens(t *testing.T) {
	rules := Tokens{MaximumDepth: Unlimited, MaximumNodes: Unlimited}
	value, ok := rules.Decode([]byte(`{"a":[1.0,"x",true,null,{}],"b":[]}`))
	want := map[string]any{
		"a": []any{json.Number("1.0"), "x", true, nil, map[string]any{}},
		"b": []any(nil),
	}
	if !ok || !reflect.DeepEqual(value, want) {
		t.Errorf("Decode = %#v, %t, want %#v", value, ok, want)
	}
	for _, raw := range []string{
		"", "{", "[1,]", "[1", `{"a":1,"a":2}`, `{"a":1,"\u0061":2}`, `{"a":{"b":1,"b":2}}`,
		"{} {}", "{}x", "]", "\xef\xbb\xbf{}",
	} {
		if value, ok := rules.Decode([]byte(raw)); ok || value != nil {
			t.Errorf("Decode(%q) = %#v, %t, want a refusal", raw, value, ok)
		}
		if rules.Valid([]byte(raw)) {
			t.Errorf("Valid(%q) accepted the document", raw)
		}
	}
	if !rules.Valid([]byte(`{"a":{"b":1},"b":{"b":2}}`)) {
		t.Error("refused one name in two different objects")
	}
	rules.Number = CanonicalUnsigned
	if !rules.Valid([]byte("[0,10]")) || rules.Valid([]byte("[0,1.0]")) {
		t.Error("Number did not decide which numbers are accepted")
	}
}

func TestCanonicalNumbers(t *testing.T) {
	for number, want := range map[json.Number]uint64{"0": 0, "10": 10, "18446744073709551615": 18446744073709551615} {
		if value, ok := CanonicalUint64(number); !ok || value != want || !CanonicalUnsigned(number) {
			t.Errorf("CanonicalUint64(%q) = %d, %t, want %d", number, value, ok, want)
		}
	}
	const overflow = json.Number("18446744073709551616")
	if _, ok := CanonicalUint64(overflow); ok || !CanonicalUnsigned(overflow) {
		t.Error("a canonical number over the uint64 range must fail only CanonicalUint64")
	}
	for _, number := range []json.Number{"", "00", "01", "-0", "-1", "1.0", "1e2"} {
		if _, ok := CanonicalUint64(number); ok || CanonicalUnsigned(number) {
			t.Errorf("accepted %q", number)
		}
	}
}

func TestHasUnpairedSurrogateEscape(t *testing.T) {
	for raw, want := range map[string]bool{
		`"plain"`:              false,
		`"\ud83d\ude00"`:       false,
		`"\\ud800"`:            false,
		`"\\\ud800"`:           true,
		`"\ud800"`:             true,
		`"\uDFFF"`:             true,
		`"\ud800\u0061"`:       true,
		`"\ud800\ud83d\ude00"`: true,
		`"\ud83d\ude00\udc00"`: true,
		// Malformed escapes are left to the syntax check.
		`"\`:      false,
		`"\u`:     false,
		`"\uzzzz`: false,
	} {
		if got := HasUnpairedSurrogateEscape([]byte(raw)); got != want {
			t.Errorf("HasUnpairedSurrogateEscape(%q) = %t, want %t", raw, got, want)
		}
	}
}

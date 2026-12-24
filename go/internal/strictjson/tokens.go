package strictjson

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"strconv"
)

// Unlimited is a limit that never refuses a document.
const Unlimited uint64 = math.MaxUint64

// Tokens holds the rules of one check over encoding/json's tokens. Every read
// refuses duplicate member names and trailing data. A zero limit admits nothing.
type Tokens struct {
	// MaximumDepth counts containers: a root object or array is at depth one.
	MaximumDepth uint64
	// MaximumNodes counts every value, the root included, but not member names.
	MaximumNodes uint64
	// ScalarsHaveDepth also places each scalar one level below its container, so
	// a non-empty container at the maximum depth is refused.
	ScalarsHaveDepth bool
	// RejectNull is for documents with no nullable members. Otherwise null
	// can leave a required integer at its zero value during typed decoding.
	RejectNull bool
	// Number refuses a number when it returns false. Nil accepts every number.
	Number func(json.Number) bool
}

// Valid reports whether raw is one complete JSON document within the rules.
func (rules Tokens) Valid(raw []byte) bool {
	_, ok := rules.read(raw, false)
	return ok
}

// Decode returns the document as map[string]any, []any, string, json.Number,
// bool or nil. An empty array is a nil []any.
func (rules Tokens) Decode(raw []byte) (any, bool) {
	return rules.read(raw, true)
}

func (rules Tokens) read(raw []byte, keep bool) (any, bool) {
	r := tokenReader{decoder: json.NewDecoder(bytes.NewReader(raw)), rules: rules, keep: keep}
	r.decoder.UseNumber()
	value, ok := r.value(1)
	if !ok {
		return nil, false
	}
	if _, err := r.decoder.Token(); err != io.EOF {
		return nil, false
	}
	return value, true
}

type tokenReader struct {
	decoder *json.Decoder
	rules   Tokens
	nodes   uint64
	// keep retains the values read. Without it a read only checks them.
	keep bool
}

func (r *tokenReader) value(depth uint64) (any, bool) {
	r.nodes++
	if r.nodes > r.rules.MaximumNodes {
		return nil, false
	}
	token, err := r.decoder.Token()
	if err != nil || (token == nil && r.rules.RejectNull) {
		return nil, false
	}
	delimiter, isContainer := token.(json.Delim)
	if (isContainer || r.rules.ScalarsHaveDepth) && depth > r.rules.MaximumDepth {
		return nil, false
	}
	if !isContainer {
		number, isNumber := token.(json.Number)
		return token, !isNumber || r.rules.Number == nil || r.rules.Number(number)
	}
	switch delimiter {
	case '{':
		return r.object(depth)
	case '[':
		return r.array(depth)
	default:
		return nil, false
	}
}

func (r *tokenReader) object(depth uint64) (any, bool) {
	members := map[string]any{}
	for r.decoder.More() {
		token, err := r.decoder.Token()
		if err != nil {
			return nil, false
		}
		name, isString := token.(string)
		if !isString {
			return nil, false
		}
		if _, duplicate := members[name]; duplicate {
			return nil, false
		}
		value, ok := r.value(depth + 1)
		if !ok {
			return nil, false
		}
		if !r.keep {
			value = nil
		}
		members[name] = value
	}
	if _, err := r.decoder.Token(); err != nil {
		return nil, false
	}
	return members, true
}

func (r *tokenReader) array(depth uint64) (any, bool) {
	var items []any
	for r.decoder.More() {
		value, ok := r.value(depth + 1)
		if !ok {
			return nil, false
		}
		if r.keep {
			items = append(items, value)
		}
	}
	if _, err := r.decoder.Token(); err != nil {
		return nil, false
	}
	return items, true
}

// CanonicalUnsigned reports whether number is spelled 0 or [1-9][0-9]*. JSON
// also permits signed, fractional and exponent spellings of a whole number.
func CanonicalUnsigned(number json.Number) bool {
	text := string(number)
	if text == "" || (text[0] == '0' && text != "0") {
		return false
	}
	for index := range len(text) {
		if !isDigit(text[index]) {
			return false
		}
	}
	return true
}

// CanonicalUint64 returns the value of a canonical number that fits in a uint64.
func CanonicalUint64(number json.Number) (uint64, bool) {
	if !CanonicalUnsigned(number) {
		return 0, false
	}
	value, err := strconv.ParseUint(string(number), 10, 64)
	return value, err == nil
}

// HasUnpairedSurrogateEscape reports an escaped UTF-16 surrogate in a string that
// is not half of a high-then-low pair. encoding/json would silently rewrite it to
// U+FFFD, which utf8.Valid on the raw bytes cannot see. The scan does not check
// syntax: the caller must also refuse a document that is not valid JSON.
func HasUnpairedSurrogateEscape(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) || raw[i] != 'u' {
			continue
		}
		unit, ok := hexUnit(raw, i+1)
		if !ok {
			continue
		}
		i += 4
		switch {
		case isHighSurrogate(unit):
			if i+2 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return true
			}
			low, ok := hexUnit(raw, i+3)
			if !ok || !isLowSurrogate(low) {
				return true
			}
			i += 6
		case isLowSurrogate(unit):
			return true
		}
	}
	return false
}

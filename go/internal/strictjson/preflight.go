// Package strictjson checks the original bytes of a JSON document before typed
// decoding. encoding/json keeps only the last duplicate member, rewrites
// unpaired surrogate escapes and applies no node limit, so a decoder that needs
// those refusals must look at the document first.
//
// The package has two readers because its callers accept different documents.
// Preflight is a byte-level lexer that refuses unpaired surrogate escapes.
// Tokens follows encoding/json's own tokeniser. Each caller supplies its limits
// and keeps its own error.
package strictjson

import (
	"bytes"
	"encoding/json"
)

// Preflight holds the rules of one byte-level check. A zero limit admits nothing.
type Preflight struct {
	// MaximumDepth counts containers: a root object or array is at depth one.
	MaximumDepth uint64
	// MaximumNodes counts every value, the root included, but not member names.
	MaximumNodes uint64
	// PlainMemberNames refuses a member name written with any escape, so a
	// name is matched by its original bytes as the other languages' readers do.
	PlainMemberNames bool
	// CanonicalUnsignedNumbers refuses signed, leading-zero, fractional and
	// exponent number spellings, accepting only 0 or [1-9][0-9]*.
	CanonicalUnsignedNumbers bool
}

// Valid reports whether raw is one complete JSON document within the rules.
// The caller checks the byte length, UTF-8 validity and any byte order mark.
func (rules Preflight) Valid(raw []byte) bool {
	l := lexer{raw: raw, rules: rules}
	l.space()
	if !l.value(0) {
		return false
	}
	l.space()
	return l.position == len(l.raw)
}

type lexer struct {
	raw      []byte
	rules    Preflight
	position int
	nodes    uint64
}

func (l *lexer) value(depth uint64) bool {
	l.nodes++
	if l.nodes > l.rules.MaximumNodes || l.position >= len(l.raw) {
		return false
	}
	switch l.raw[l.position] {
	case '{':
		return l.object(depth + 1)
	case '[':
		return l.array(depth + 1)
	case '"':
		_, ok := l.string()
		return ok
	case 't':
		return l.literal("true")
	case 'f':
		return l.literal("false")
	case 'n':
		return l.literal("null")
	default:
		return l.number()
	}
}

func (l *lexer) object(depth uint64) bool {
	if depth > l.rules.MaximumDepth {
		return false
	}
	l.position++
	l.space()
	if l.take('}') {
		return true
	}
	names := map[string]struct{}{}
	for {
		start := l.position
		name, ok := l.string()
		if !ok || (l.rules.PlainMemberNames && bytes.IndexByte(l.raw[start:l.position], '\\') >= 0) {
			return false
		}
		if _, duplicate := names[name]; duplicate {
			return false
		}
		names[name] = struct{}{}
		l.space()
		if !l.take(':') {
			return false
		}
		l.space()
		if !l.value(depth) {
			return false
		}
		l.space()
		if l.take('}') {
			return true
		}
		if !l.take(',') {
			return false
		}
		l.space()
	}
}

func (l *lexer) array(depth uint64) bool {
	if depth > l.rules.MaximumDepth {
		return false
	}
	l.position++
	l.space()
	if l.take(']') {
		return true
	}
	for {
		if !l.value(depth) {
			return false
		}
		l.space()
		if l.take(']') {
			return true
		}
		if !l.take(',') {
			return false
		}
		l.space()
	}
}

func (l *lexer) string() (string, bool) {
	start := l.position
	if !l.take('"') {
		return "", false
	}
	for l.position < len(l.raw) {
		switch b := l.raw[l.position]; {
		case b == '"':
			l.position++
			var value string
			if json.Unmarshal(l.raw[start:l.position], &value) != nil {
				return "", false
			}
			return value, true
		case b < 0x20:
			return "", false
		case b == '\\':
			l.position++
			if !l.escape() {
				return "", false
			}
		default:
			l.position++
		}
	}
	return "", false
}

// escape consumes the part of an escape after its backslash. A surrogate must
// be half of a high-then-low pair.
func (l *lexer) escape() bool {
	if l.position >= len(l.raw) {
		return false
	}
	switch l.raw[l.position] {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		l.position++
		return true
	case 'u':
	default:
		return false
	}
	unit, ok := hexUnit(l.raw, l.position+1)
	if !ok || isLowSurrogate(unit) {
		return false
	}
	l.position += 5
	if !isHighSurrogate(unit) {
		return true
	}
	if !l.take('\\') || !l.take('u') {
		return false
	}
	low, ok := hexUnit(l.raw, l.position)
	l.position += 4
	return ok && isLowSurrogate(low)
}

func (l *lexer) literal(expected string) bool {
	if len(l.raw)-l.position < len(expected) || string(l.raw[l.position:l.position+len(expected)]) != expected {
		return false
	}
	l.position += len(expected)
	return true
}

func (l *lexer) number() bool {
	if !l.rules.CanonicalUnsignedNumbers {
		l.take('-')
	}
	if l.take('0') {
		if l.position < len(l.raw) && isDigit(l.raw[l.position]) {
			return false
		}
	} else if !l.digits() {
		return false
	}
	if l.rules.CanonicalUnsignedNumbers {
		// A fraction or exponent is left unread, so the caller refuses it.
		return true
	}
	if l.take('.') && !l.digits() {
		return false
	}
	if l.take('e') || l.take('E') {
		if !l.take('+') {
			l.take('-')
		}
		return l.digits()
	}
	return true
}

func (l *lexer) digits() bool {
	start := l.position
	for l.position < len(l.raw) && isDigit(l.raw[l.position]) {
		l.position++
	}
	return l.position > start
}

func (l *lexer) space() {
	for l.position < len(l.raw) {
		switch l.raw[l.position] {
		case ' ', '\t', '\r', '\n':
			l.position++
		default:
			return
		}
	}
}

func (l *lexer) take(want byte) bool {
	if l.position < len(l.raw) && l.raw[l.position] == want {
		l.position++
		return true
	}
	return false
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isHighSurrogate(unit uint16) bool { return unit >= 0xd800 && unit <= 0xdbff }

func isLowSurrogate(unit uint16) bool { return unit >= 0xdc00 && unit <= 0xdfff }

func hexUnit(raw []byte, start int) (uint16, bool) {
	if start+4 > len(raw) {
		return 0, false
	}
	var unit uint16
	for _, b := range raw[start : start+4] {
		var digit byte
		switch {
		case isDigit(b):
			digit = b - '0'
		case b >= 'a' && b <= 'f':
			digit = b - 'a' + 10
		case b >= 'A' && b <= 'F':
			digit = b - 'A' + 10
		default:
			return 0, false
		}
		unit = unit<<4 | uint16(digit)
	}
	return unit, true
}

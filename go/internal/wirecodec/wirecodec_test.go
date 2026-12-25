package wirecodec

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"
)

func TestConcatenateAndParseFrames(t *testing.T) {
	frames := [][]byte{[]byte("domain"), {1}, {}, []byte("payload")}
	encoded, err := ConcatenateFrames(frames, 2)
	if err != nil {
		t.Fatalf("ConcatenateFrames: %v", err)
	}
	parsed, err := ParseFrames(encoded, 2, len(frames))
	if err != nil {
		t.Fatalf("ParseFrames: %v", err)
	}
	if len(parsed) != len(frames) {
		t.Fatalf("frame count = %d, want %d", len(parsed), len(frames))
	}
	for i := range frames {
		if !bytes.Equal(parsed[i], frames[i]) {
			t.Fatalf("frame %d = %x, want %x", i, parsed[i], frames[i])
		}
	}

	if _, err := ParseFrames(encoded, 2, len(frames)-1); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on under-count, got %v", err)
	}
	if _, err := ParseFrames(encoded, 2, len(frames)+1); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on over-count, got %v", err)
	}
	if _, err := ParseFrames(encoded[:len(encoded)-1], 2, len(frames)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on truncated payload, got %v", err)
	}
	if _, err := ParseFrames(append(append([]byte(nil), encoded...), 0), 2, len(frames)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on trailing length byte, got %v", err)
	}

	bounded, err := ParseBoundedFrames(encoded, 2, -1)
	if err != nil || len(bounded) != len(frames) {
		t.Fatalf("ParseBoundedFrames unbounded: len=%d err=%v", len(bounded), err)
	}
	if _, err := ParseBoundedFrames(encoded, 2, len(frames)-1); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on exceeded bound, got %v", err)
	}
}

func TestFrameLengthBoundariesAndWidths(t *testing.T) {
	if _, err := ConcatenateFrames([][]byte{[]byte("a")}, 0); !errors.Is(err, ErrInvalidFrameLengthWidth) {
		t.Fatalf("width 0 error = %v", err)
	}
	if _, err := ConcatenateFrames([][]byte{[]byte("a")}, 9); !errors.Is(err, ErrInvalidFrameLengthWidth) {
		t.Fatalf("width 9 error = %v", err)
	}
	if _, err := ConcatenateFrames([][]byte{bytes.Repeat([]byte("x"), 65535)}, 2); err != nil {
		t.Fatalf("max 2-byte frame failed: %v", err)
	}
	if _, err := ConcatenateFrames([][]byte{bytes.Repeat([]byte("x"), 65536)}, 2); !errors.Is(err, ErrFrameTooLong) {
		t.Fatalf("expected ErrFrameTooLong, got %v", err)
	}
	encoded4, err := ConcatenateFrames([][]byte{bytes.Repeat([]byte("x"), 65536)}, 4)
	if err != nil {
		t.Fatalf("4-byte frame failed: %v", err)
	}
	decoded4, err := ParseFrames(encoded4, 4, 1)
	if err != nil || len(decoded4[0]) != 65536 {
		t.Fatalf("4-byte parse failed: err=%v", err)
	}
}

func TestUint64Encoding(t *testing.T) {
	encoded, err := EncodeUint64(0x0102030405060708, Uint64FrameBytes)
	if err != nil {
		t.Fatalf("EncodeUint64: %v", err)
	}
	decoded, err := DecodeUint64(encoded, Uint64FrameBytes)
	if err != nil || decoded != 0x0102030405060708 {
		t.Fatalf("DecodeUint64 = %x err=%v", decoded, err)
	}
	if _, err := EncodeUint64(1, 4); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on wrong width, got %v", err)
	}
	if _, err := DecodeUint64([]byte{1, 2}, Uint64FrameBytes); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame on short slice, got %v", err)
	}
}

func TestUUIDCodec(t *testing.T) {
	valid := "00112233-4455-6677-8899-aabbccddeeff"
	raw, err := DecodeUUID(valid)
	if err != nil {
		t.Fatalf("DecodeUUID: %v", err)
	}
	roundTrip, err := EncodeUUID(raw)
	if err != nil || roundTrip != valid {
		t.Fatalf("EncodeUUID = %q err=%v", roundTrip, err)
	}
	for _, invalid := range []string{
		"",
		"00112233-4455-6677-8899-AABBCCDDEEFF",
		"00112233-4455-6677-8899aabbccddeeff",
		"00112233445566778899aabbccddeeff",
		"00112233-4455-6677-8899-aabbccddee-f",
		"00112233-4455-6677-8899-aabbccddeefg",
	} {
		if _, err := DecodeUUID(invalid); !errors.Is(err, ErrInvalidUUID) {
			t.Fatalf("DecodeUUID(%q) = %v, want ErrInvalidUUID", invalid, err)
		}
	}
	if _, err := EncodeUUID(raw[:15]); !errors.Is(err, ErrInvalidUUID) {
		t.Fatalf("EncodeUUID short slice = %v", err)
	}
}

func TestBase64URLCodec(t *testing.T) {
	input := bytes.Repeat([]byte{0xab}, 32)
	encoded, err := EncodeBase64URLFixed(input, 32)
	if err != nil {
		t.Fatalf("EncodeBase64URLFixed: %v", err)
	}
	decoded, err := DecodeBase64URLFixed(encoded, 32)
	if err != nil || !bytes.Equal(decoded, input) {
		t.Fatalf("DecodeBase64URLFixed: err=%v", err)
	}

	// Non-canonical trailing bit set in the 43rd character for 32 bytes.
	nonCanonical := encoded[:42] + "B"
	if raw, err := base64.RawURLEncoding.DecodeString(nonCanonical); err != nil || len(raw) != 32 {
		t.Fatalf("test fixture setup failed: %v", err)
	}
	if _, err := DecodeBase64URLFixed(nonCanonical, 32); !errors.Is(err, ErrInvalidBase64URL) {
		t.Fatalf("accepted non-canonical trailing bits: %v", err)
	}
	for _, invalid := range []string{
		"",
		encoded + "=",
		"abc+def",
		"abc/def",
		encoded[:40] + "\n" + encoded[40:],
	} {
		if _, err := DecodeBase64URLFixed(invalid, 32); !errors.Is(err, ErrInvalidBase64URL) {
			t.Fatalf("DecodeBase64URLFixed(%q) = %v, want ErrInvalidBase64URL", invalid, err)
		}
	}
	if _, err := DecodeBase64URL(""); err != nil {
		t.Fatalf("DecodeBase64URL(\"\") = %v", err)
	}
}

// Package wirecodec provides shared length-prefixed framing, big-endian uint64,
// canonical lowercase UUID, and canonical base64url helpers for BrewMDM wire
// protocols. Callers supply their own limits and map errors locally.
package wirecodec

import (
	"encoding/binary"
	"errors"
	"math"
)

// Uint64FrameBytes is the canonical byte width of an encoded uint64 frame.
const Uint64FrameBytes uint64 = 8

var (
	// ErrInvalidFrameLengthWidth reports a length-prefix width outside 1..8 bytes.
	ErrInvalidFrameLengthWidth = errors.New("invalid wirecodec frame length width")
	// ErrFrameTooLong reports a frame whose payload exceeds the prefix width.
	ErrFrameTooLong = errors.New("wirecodec frame exceeds length prefix")
	// ErrInvalidFrame reports truncated, overflowing, or over-count framed bytes.
	ErrInvalidFrame = errors.New("invalid wirecodec frame")
)

// ConcatenateFrames encodes each frame after a big-endian length prefix of
// lengthBytes bytes (1..8).
func ConcatenateFrames(frames [][]byte, lengthBytes uint64) ([]byte, error) {
	if lengthBytes == 0 || lengthBytes > 8 {
		return nil, ErrInvalidFrameLengthWidth
	}
	width := int(lengthBytes)
	maxFrameLength := ^uint64(0)
	if lengthBytes < 8 {
		maxFrameLength = (uint64(1) << (lengthBytes * 8)) - 1
	}
	total := 0
	for _, frame := range frames {
		if uint64(len(frame)) > maxFrameLength {
			return nil, ErrFrameTooLong
		}
		if len(frame) > math.MaxInt-width || total > math.MaxInt-(width+len(frame)) {
			return nil, ErrFrameTooLong
		}
		total += width + len(frame)
	}
	out := make([]byte, 0, total)
	var prefix [8]byte
	for _, frame := range frames {
		binary.BigEndian.PutUint64(prefix[:], uint64(len(frame)))
		out = append(out, prefix[8-width:]...)
		out = append(out, frame...)
	}
	return out, nil
}

// ParseFrames decodes exactly count length-prefixed frames from raw.
func ParseFrames(raw []byte, lengthBytes uint64, count int) ([][]byte, error) {
	if count < 0 {
		return nil, ErrInvalidFrame
	}
	frames, err := ParseBoundedFrames(raw, lengthBytes, count)
	if err != nil || len(frames) != count {
		return nil, ErrInvalidFrame
	}
	return frames, nil
}

// ParseBoundedFrames decodes length-prefixed frames from raw. A non-negative
// maxFrames rejects inputs containing more than maxFrames frames; a negative
// maxFrames imposes no frame-count cap.
func ParseBoundedFrames(raw []byte, lengthBytes uint64, maxFrames int) ([][]byte, error) {
	if lengthBytes == 0 || lengthBytes > 8 {
		return nil, ErrInvalidFrameLengthWidth
	}
	width := int(lengthBytes)
	var frames [][]byte
	if maxFrames > 0 {
		capacity := min(maxFrames, len(raw)/width)
		frames = make([][]byte, 0, capacity)
	}
	var prefix [8]byte
	for offset := 0; offset < len(raw); {
		if (maxFrames >= 0 && len(frames) == maxFrames) || offset+width > len(raw) {
			return nil, ErrInvalidFrame
		}
		clear(prefix[:])
		copy(prefix[8-width:], raw[offset:offset+width])
		n := binary.BigEndian.Uint64(prefix[:])
		offset += width
		if n > uint64(len(raw)-offset) {
			return nil, ErrInvalidFrame
		}
		length := int(n)
		frames = append(frames, append([]byte(nil), raw[offset:offset+length]...))
		offset += length
	}
	return frames, nil
}

// EncodeUint64 encodes value as an unsigned big-endian integer of width bytes.
func EncodeUint64(value, width uint64) ([]byte, error) {
	if width != Uint64FrameBytes {
		return nil, ErrInvalidFrame
	}
	out := make([]byte, Uint64FrameBytes)
	binary.BigEndian.PutUint64(out, value)
	return out, nil
}

// DecodeUint64 decodes an unsigned big-endian integer of width bytes from raw.
func DecodeUint64(raw []byte, width uint64) (uint64, error) {
	if width != Uint64FrameBytes || uint64(len(raw)) != width {
		return 0, ErrInvalidFrame
	}
	return binary.BigEndian.Uint64(raw), nil
}

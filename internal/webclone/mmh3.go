package webclone

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
)

const (
	mmh3C1 uint32 = 0xcc9e2d51
	mmh3C2 uint32 = 0x1b873593
)

// MurmurHash3x86_32 implements the canonical MurmurHash3 x86 32-bit algorithm
// returning a signed int32 matching Python mmh3.hash / Shodan / FOFA.
func MurmurHash3x86_32(data []byte, seed uint32) int32 {
	h1 := seed
	n := len(data)
	nblocks := n / 4

	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4 : i*4+4])
		k1 *= mmh3C1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= mmh3C2

		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}

	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= mmh3C1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= mmh3C2
		h1 ^= k1
	}

	h1 ^= uint32(n)
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16

	return int32(h1)
}

// FaviconMMH3 computes the Shodan/FOFA favicon MurmurHash3 (seed=0) over the
// RFC 2045 line-wrapped (76 chars + trailing '\n') standard Base64 encoding
// of rawFavicon, matching Python's mmh3.hash(codecs.encode(raw, "base64")).
func FaviconMMH3(rawFavicon []byte) int32 {
	if len(rawFavicon) == 0 {
		return 0
	}
	encoded := base64.StdEncoding.EncodeToString(rawFavicon)
	var buf bytes.Buffer
	buf.Grow(len(encoded) + len(encoded)/76 + 2)
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		buf.WriteString(encoded[i:end])
		buf.WriteByte('\n')
	}
	return MurmurHash3x86_32(buf.Bytes(), 0)
}

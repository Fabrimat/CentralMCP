package gateway

import (
	"crypto/sha256"
	"encoding/binary"
)

// digest is a SHA-256 of parts, as a 32-byte string. It stands in for whole
// JSON documents that are only kept to notice a change, so memory does not
// grow with the size of the tool schemas. Each part is length-prefixed, so
// ("ab", "c") and ("a", "bc") differ.
func digest(parts ...string) string {
	h := sha256.New()
	var n [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(n[:], uint64(len(p)))
		h.Write(n[:])
		h.Write([]byte(p))
	}
	return string(h.Sum(nil))
}

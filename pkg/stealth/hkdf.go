package stealth

import (
	"crypto/hmac"
	"crypto/sha256"
)

// DeriveSubkey derives a domain-separated 32-byte subkey from the master PSK
// using RFC 5869 HKDF-SHA256 (Extract + 1-block Expand), ensuring token MACs,
// timestamp masks, client/server EKM proofs, QUIC AEAD, and port-hopping never
// reuse raw key material.
func DeriveSubkey(psk []byte, info string) []byte {
	extract := hmac.New(sha256.New, []byte("nexus-tunnel-hkdf-v5"))
	extract.Write(psk)
	prk := extract.Sum(nil)

	expand := hmac.New(sha256.New, prk)
	expand.Write([]byte(info))
	expand.Write([]byte{0x01})
	return expand.Sum(nil)
}

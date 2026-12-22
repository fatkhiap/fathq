package main

import (
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
)

// Just enough of the TLS 1.3 key schedule (RFC 8446, 7.1) to turn a recovered
// shared secret into the client handshake traffic secret. TLS_AES_128_GCM_SHA256
// only.

func hkdfExpandLabel(secret []byte, label string, context []byte, length int) []byte {
	var info []byte
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	full := "tls13 " + label
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		panic("keysched: expand: " + err.Error())
	}
	return out
}

func hkdfExtract(salt, ikm []byte) []byte {
	out, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		panic("keysched: extract: " + err.Error())
	}
	return out
}

func deriveSecret(secret []byte, label string, messages []byte) []byte {
	h := sha256.Sum256(messages)
	return hkdfExpandLabel(secret, label, h[:], sha256.Size)
}

// clientHandshakeTrafficSecret derives the secret from the (EC)DHE shared
// secret and the ClientHello..ServerHello transcript, with no pre-shared key.
func clientHandshakeTrafficSecret(sharedKey, transcript []byte) []byte {
	zero := make([]byte, sha256.Size)
	earlySecret := hkdfExtract(nil, zero)
	derived := deriveSecret(earlySecret, "derived", nil)
	handshakeSecret := hkdfExtract(derived, sharedKey)
	return deriveSecret(handshakeSecret, "c hs traffic", transcript)
}

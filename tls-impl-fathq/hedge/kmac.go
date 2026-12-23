package hedge

import "crypto/sha3"

// KMAC256 and KMACXOF256 as in NIST SP 800-185, built on crypto/sha3's cSHAKE256.

const kmacRate = 136

func leftEncode(x uint64) []byte {
	var b [9]byte
	n := 8
	for n > 1 && byte(x>>(8*(n-1))) == 0 {
		n--
	}
	for i := 0; i < n; i++ {
		b[1+i] = byte(x >> (8 * (n - 1 - i)))
	}
	b[0] = byte(n)
	return b[:n+1]
}

func rightEncode(x uint64) []byte {
	l := leftEncode(x)
	return append(l[1:], l[0])
}

func bytepadKey(key []byte) []byte {
	z := append(leftEncode(kmacRate), leftEncode(uint64(8*len(key)))...)
	z = append(z, key...)
	if r := len(z) % kmacRate; r != 0 {
		z = append(z, make([]byte, kmacRate-r)...)
	}
	return z
}

func kmac(key, x []byte, n int, custom []byte, xof bool) []byte {
	h := sha3.NewCSHAKE256([]byte("KMAC"), custom)
	h.Write(bytepadKey(key))
	h.Write(x)
	if xof {
		h.Write(rightEncode(0))
	} else {
		h.Write(rightEncode(uint64(8 * n)))
	}
	out := make([]byte, n)
	h.Read(out)
	return out
}

// KMAC256 returns n octets of KMAC256(key, x, 8n, custom).
func KMAC256(key, x []byte, n int, custom []byte) []byte { return kmac(key, x, n, custom, false) }

// KMACXOF256 returns n octets of KMACXOF256(key, x, custom).
func KMACXOF256(key, x []byte, n int, custom []byte) []byte { return kmac(key, x, n, custom, true) }

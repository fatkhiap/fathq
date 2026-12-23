// Package hedge holds the server randomness modes of the harness as io.Reader
// values for tls.Config.Rand. Every mode is deterministic given its inputs, so
// the attacker can replay a candidate seed.
package hedge

import (
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"io"
)

// DOM is the domain string of QSH, as in the paper, Section 6.1.
const DOM = "QSH-v1"

// Tag1 and Tag2 are the two labels of RFC 8937, Section 3.
const (
	Tag1 = "tls13 randomness improvement sig"
	Tag2 = "tls13 randomness improvement prf"
)

// L is the number of OS-random bytes RFC 8937 feeds into Extract.
const L = 32

// FATH-Q parameters: XDraws*XN octets of coins per session, then the
// XState-octet next state from the same KMACXOF256 output. XState must exceed
// the 136-octet rate for the post-quantum PRF bound to apply.
const (
	XDom   = "FATHQ-v2"
	XDraws = 3
	XN     = 64
	XState = 256
)

func shake(in []byte, outLen int) []byte {
	h := sha3.NewSHAKE256()
	h.Write(in)
	out := make([]byte, outLen)
	h.Read(out)
	return out
}

// FATHQRoot derives the FATH-Q chain root from a provisioning seed.
func FATHQRoot(seed []byte) []byte {
	return shake(LP([]byte(XDom), []byte("root"), seed), XState)
}

// FATHQSession runs one KMACXOF256 call keyed with the state over
// lp("sesi", r_os, pb) and returns the session coins and the next state. The
// caller drops the old state.
func FATHQSession(state, osr, pb []byte) (coins, next []byte) {
	n := XDraws * XN
	out := KMACXOF256(state, LP([]byte("sesi"), osr, pb), n+XState, []byte(XDom))
	return out[:n], out[n:]
}

// FATHQFork re-keys the chain in a forked child.
func FATHQFork(state []byte, id uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], id)
	return KMACXOF256(state, LP([]byte("fork"), b[:]), XState, []byte(XDom))
}

// LP is the injective length-prefixed encoding used throughout: each part is
// preceded by its length as four big-endian octets.
func LP(parts ...[]byte) []byte {
	out := make([]byte, 0, 64)
	var n [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(n[:], uint32(len(p)))
		out = append(out, n[:]...)
		out = append(out, p...)
	}
	return out
}

func expand(key []byte, info []byte, n int) []byte {
	out, err := hkdf.Expand(sha3.New256, key, string(info), n)
	if err != nil {
		panic("hedge: expand: " + err.Error())
	}
	return out
}

func extract(salt, ikm []byte) []byte {
	out, err := hkdf.Extract(sha3.New256, ikm, salt)
	if err != nil {
		panic("hedge: extract: " + err.Error())
	}
	return out
}

// WeakStream is an RNG whose output is fixed by a seed from a 2^Bits space.
type WeakStream struct {
	key []byte
	ctr uint64
}

func NewWeakStream(seed uint64, bits uint) *WeakStream {
	var s [8]byte
	binary.BigEndian.PutUint64(s[:], seed&((1<<bits)-1))
	k := sha3.Sum256(append([]byte("weak-rng-seed"), s[:]...))
	return &WeakStream{key: k[:]}
}

func (w *WeakStream) Read(p []byte) (int, error) {
	var c [8]byte
	binary.BigEndian.PutUint64(c[:], w.ctr)
	w.ctr++
	copy(p, expand(w.key, append([]byte("weak-rng-stream"), c[:]...), len(p)))
	return len(p), nil
}

type Mode int

const (
	ModeHonest Mode = iota
	ModeWeak
	ModeRFC8937
	ModeStatic
	ModeQSH
	ModeFATHQ
)

func (m Mode) String() string {
	switch m {
	case ModeHonest:
		return "honest"
	case ModeWeak:
		return "weak"
	case ModeRFC8937:
		return "rfc8937"
	case ModeStatic:
		return "static"
	case ModeQSH:
		return "qsh"
	case ModeFATHQ:
		return "fathq"
	}
	return "?"
}

// Reader is the Config.Rand of one TLS connection. Reads before SetPeerBinding
// (the server random) are hedged without the peer binding.
type Reader struct {
	Mode   Mode
	OS     io.Reader          // possibly weak
	SigKey ed25519.PrivateKey // ModeRFC8937 only
	State  []byte             // ModeQSH and ModeStatic: H_i, or the fixed secret K
	// Counter is the persistent counter of the static hedge (Sullivan draft, App. B).
	Counter uint64

	// SigHash optionally carries H(Sig(sk, tag1)) so the attacker computes it once.
	SigHash []byte

	peerBind   []byte
	peerRandom []byte
	readIdx    uint32

	// FATH-Q session buffer: one squeeze serves every draw of the session.
	fathqBuf  []byte
	fathqOff  int
	fathqSeen string // peer binding the current buffer was derived under

	// Log records the size of every Read so the attacker can replay the sequence.
	Log []int
}

// SetPeerBinding is called by the patched crypto/tls (matched structurally, so
// no import is needed). QSH hashes the peer key share and random; FATH-Q takes
// the 32-octet client random as is.
func (r *Reader) SetPeerBinding(peerKeyShare, peerRandom []byte) {
	r.peerRandom = append(r.peerRandom[:0], peerRandom...)
	if r.Mode == ModeQSH {
		b := sha3.Sum256(LP([]byte(DOM+"/peer"), peerKeyShare, peerRandom))
		r.peerBind = b[:]
	}
}

func (r *Reader) Read(p []byte) (int, error) {
	n := len(p)
	r.Log = append(r.Log, n)
	idx := r.readIdx
	r.readIdx++

	switch r.Mode {
	case ModeHonest:
		return io.ReadFull(rand.Reader, p)
	case ModeWeak:
		return io.ReadFull(r.OS, p)
	case ModeRFC8937:
		osr := make([]byte, L)
		if _, err := io.ReadFull(r.OS, osr); err != nil {
			return 0, err
		}
		// G'(n) = Expand(Extract(H(Sig(sk, tag1)), G(L)), tag2, n)
		sh := r.SigHash
		if sh == nil && len(r.SigKey) == 0 {
			return 0, errors.New("hedge: no signing key")
		}
		if sh == nil {
			sig := ed25519.Sign(r.SigKey, []byte(Tag1))
			h := sha3.Sum256(sig)
			sh = h[:]
		}
		prk := extract(sh, osr)
		copy(p, expand(prk, []byte(Tag2), n))
		return n, nil
	case ModeStatic:
		osr := make([]byte, n)
		if _, err := io.ReadFull(r.OS, osr); err != nil {
			return 0, err
		}
		if len(r.State) == 0 {
			return 0, errors.New("hedge: no device secret")
		}
		var c [8]byte
		binary.BigEndian.PutUint64(c[:], r.Counter)
		r.Counter++
		copy(p, expand(r.State, LP([]byte("coins"), osr, c[:]), n))
		return n, nil
	case ModeQSH:
		osr := make([]byte, n)
		if _, err := io.ReadFull(r.OS, osr); err != nil {
			return 0, err
		}
		if len(r.State) == 0 {
			return 0, errors.New("hedge: no device secret")
		}
		var i [4]byte
		binary.BigEndian.PutUint32(i[:], idx)
		info := LP([]byte("coins"), osr, r.peerBind, i[:])
		copy(p, expand(r.State, info, n))
		return n, nil
	case ModeFATHQ:
		if len(r.State) == 0 {
			return 0, errors.New("hedge: no device secret")
		}
		// New squeeze when there is no buffer, it would run out, or the peer binding
		// arrived since. The server random is read before the peer key share, so one
		// handshake costs two squeezes.
		if r.fathqBuf == nil || r.fathqOff+n > len(r.fathqBuf) ||
			r.fathqSeen != string(r.peerRandom) {
			osr := make([]byte, L)
			if _, err := io.ReadFull(r.OS, osr); err != nil {
				return 0, err
			}
			r.fathqBuf, r.State = FATHQSession(r.State, osr, r.peerRandom)
			r.fathqOff = 0
			r.fathqSeen = string(r.peerRandom)
		}
		if r.fathqOff+n > len(r.fathqBuf) {
			return 0, errors.New("hedge: fathq draw larger than one session budget")
		}
		copy(p, r.fathqBuf[r.fathqOff:r.fathqOff+n])
		r.fathqOff += n
		return n, nil
	}
	panic("hedge: unknown mode")
}

// Ratchet advances a QSH epoch and returns the next state. The caller must
// erase the old one; in this prototype the old slice is simply dropped.
func Ratchet(state []byte) []byte {
	return expand(state, []byte(DOM+"/ratchet"), 32)
}

// RootState derives H_0 from a provisioning seed.
func RootState(seed []byte) []byte {
	return expand(extract([]byte("hedge"), seed), []byte(DOM+"/root"), 32)
}

// DerandomizeMLKEM tells the patched crypto/tls to take the ML-KEM
// encapsulation coins from this reader as well, so that the whole server key
// share is a deterministic function of the reader's state.
func (r *Reader) DerandomizeMLKEM() bool { return true }

// Replay rebuilds a reader with the same configuration but a fresh weak seed,
// which is what the attacker does for every candidate.
func Replay(mode Mode, seed uint64, bits uint, sigKey ed25519.PrivateKey, state []byte) *Reader {
	return &Reader{Mode: mode, OS: NewWeakStream(seed, bits), SigKey: sigKey, State: state}
}

// SigHashFor returns H(Sig(sk, tag1)), the constant an attacker who has
// recovered the signing key computes once before searching the seed space.
func SigHashFor(sk ed25519.PrivateKey) []byte {
	h := sha3.Sum256(ed25519.Sign(sk, []byte(Tag1)))
	return h[:]
}

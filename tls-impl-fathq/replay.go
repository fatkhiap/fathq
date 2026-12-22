package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"

	"p1/tlsimpl/hedge"
)

const (
	mlkemEncapsulationKeySize = 1184
	mlkemCiphertextSize       = 1088
	x25519Size                = 32
)

// replayCandidate checks one candidate RNG state against the recorded handshake
// using public transcript data and whatever secret the threat model grants.
// Filters run cheapest first: server random, X25519 share, ML-KEM ciphertext.
func replayCandidate(res runResult, seed uint64, sigSeed []byte, state []byte) (bool, []byte, string) {
	mode := modeByName(res.Mode)

	var sigKey ed25519.PrivateKey
	if len(sigSeed) == ed25519.SeedSize {
		sigKey = ed25519.NewKeyFromSeed(sigSeed)
	}
	r := &hedge.Reader{Mode: mode, OS: hedge.NewWeakStream(seed, res.Bits), SigKey: sigKey, State: state, Counter: res.CounterBase}

	wantServerRandom, _ := hex.DecodeString(res.ServerRandom)
	wantShare, _ := hex.DecodeString(res.ServerKeyShare)
	clientShare, _ := hex.DecodeString(res.ClientKeyShare)
	clientRandom, _ := hex.DecodeString(res.ClientRandom)
	if len(wantShare) != mlkemCiphertextSize+x25519Size || len(clientShare) != mlkemEncapsulationKeySize+x25519Size {
		return false, nil, ""
	}

	// Step 1: the server random.
	sr := make([]byte, 32)
	if _, err := r.Read(sr); err != nil {
		return false, nil, ""
	}
	if !bytes.Equal(sr, wantServerRandom) {
		return false, nil, ""
	}

	// From here on the peer's contribution is known to the implementation.
	r.SetPeerBinding(clientShare, clientRandom)

	// Step 2: the X25519 share.
	scalar := make([]byte, 32)
	if _, err := r.Read(scalar); err != nil {
		return false, nil, ""
	}
	priv, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return false, nil, ""
	}
	if !bytes.Equal(priv.PublicKey().Bytes(), wantShare[mlkemCiphertextSize:]) {
		return false, nil, ""
	}

	// Step 3: the ML-KEM ciphertext and the shared secret.
	ssM, ctM, err := tls.P1HedgedEncapsulate(r, clientShare[:mlkemEncapsulationKeySize])
	if err != nil || !bytes.Equal(ctM, wantShare[:mlkemCiphertextSize]) {
		return false, nil, ""
	}
	peer, err := ecdh.X25519().NewPublicKey(clientShare[mlkemEncapsulationKeySize:])
	if err != nil {
		return false, nil, ""
	}
	ssX, err := priv.ECDH(peer)
	if err != nil {
		return false, nil, ""
	}
	// For X25519MLKEM768 the ML-KEM secret comes first.
	sharedKey := append(append([]byte(nil), ssM...), ssX...)
	transcript, _ := hex.DecodeString(res.Transcript)
	secret := hex.EncodeToString(clientHandshakeTrafficSecret(sharedKey, transcript))
	return true, sharedKey, secret
}

// candidateFilter1 is step 1 only (the hot loop).
func candidateFilter1(res runResult, seed uint64, sigHash []byte, state []byte, want []byte, buf []byte) bool {
	mode := modeByName(res.Mode)
	r := &hedge.Reader{Mode: mode, OS: hedge.NewWeakStream(seed, res.Bits), SigHash: sigHash, State: state, Counter: res.CounterBase}
	if _, err := r.Read(buf); err != nil {
		return false
	}
	return bytes.Equal(buf, want)
}

// canEvaluate reports whether the attacker can compute the hedge at all.
func canEvaluate(res runResult, sigHash []byte, state []byte) bool {
	r := &hedge.Reader{Mode: modeByName(res.Mode), OS: hedge.NewWeakStream(0, res.Bits),
		SigHash: sigHash, State: state, Counter: res.CounterBase}
	_, err := r.Read(make([]byte, 32))
	return err == nil
}

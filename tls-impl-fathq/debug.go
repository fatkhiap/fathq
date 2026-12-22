package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"fmt"

	"p1/tlsimpl/hedge"
)

// debugReplay prints how far a replay with the true seed gets, which is how the
// harness was calibrated against the implementation.
func debugReplay(res runResult, state []byte) {
	mode := modeByName(res.Mode)
	var sigKey ed25519.PrivateKey
	if res.SigKeySeed != "" {
		s, _ := hex.DecodeString(res.SigKeySeed)
		sigKey = ed25519.NewKeyFromSeed(s)
	}
	r := &hedge.Reader{Mode: mode, OS: hedge.NewWeakStream(res.Seed, res.Bits), SigKey: sigKey, State: state}
	wantShare, _ := hex.DecodeString(res.ServerKeyShare)
	clientShare, _ := hex.DecodeString(res.ClientKeyShare)
	clientRandom, _ := hex.DecodeString(res.ClientRandom)

	fmt.Println("srandom:", res.ServerRandom)
	r.SetPeerBinding(clientShare, clientRandom)
	for i := 0; i <= 5; i++ {
		c := make([]byte, 32)
		r.Read(c)
		fmt.Printf("read%d raw       : %s\n", i, hex.EncodeToString(c))
		priv, err := ecdh.X25519().NewPrivateKey(c)
		pub := ""
		if err == nil {
			pub = hex.EncodeToString(priv.PublicKey().Bytes())
		}
		fmt.Printf("read%d x25519 pub: %s\n", i, pub)
		_, ct, err := tls.P1HedgedEncapsulate(bytes.NewReader(c), clientShare[:mlkemEncapsulationKeySize])
		if err == nil {
			fmt.Printf("read%d mlkem ct  : %s\n", i, hex.EncodeToString(ct[:16]))
		}
	}
	fmt.Println("share x25519   :", hex.EncodeToString(wantShare[mlkemCiphertextSize:]))
	fmt.Println("share mlkem ct :", hex.EncodeToString(wantShare[:16]))
}

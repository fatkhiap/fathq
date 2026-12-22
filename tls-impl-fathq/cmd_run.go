package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"

	"p1/tlsimpl/hedge"
)

// cmdRun performs one handshake per mode and stores the observable transcript.
// It also self-checks the harness: with the weak seed known, the recorded
// server key share is reproduced and the resulting handshake traffic secret is
// compared with the one the real connection logged.
func cmdRun(args []string) {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	mode := fs.String("mode", "weak", "honest|weak|rfc8937|static|qsh|fathq")
	bits := fs.Uint("bits", 20, "entropy of the weak seed, in bits")
	seed := fs.Uint64("seed", 0, "weak seed, or 0 to draw one at random")
	out := fs.String("out", "", "output JSON file")
	fs.Parse(args)

	m := modeByName(*mode)

	s := *seed
	if s == 0 && m != hedge.ModeHonest {
		var b [8]byte
		rand.Read(b[:])
		for i := range b {
			s = s<<8 | uint64(b[i])
		}
		s &= (1 << *bits) - 1
		if s == 0 {
			s = 1
		}
	}

	var state []byte
	if m == hedge.ModeQSH || m == hedge.ModeStatic || m == hedge.ModeFATHQ {
		prov := make([]byte, 32)
		rand.Read(prov)
		state = hedge.RootState(prov)
	}

	res := runHandshake(m, *bits, s, state)
	fmt.Printf("mode=%s seed=%d reads=%v\n", res.Mode, res.Seed, res.ReadSizes)
	fmt.Printf("server key share %d bytes, client key share %d bytes\n",
		len(res.ServerKeyShare)/2, len(res.ClientKeyShare)/2)

	if m != hedge.ModeHonest {
		sigSeed, _ := hex.DecodeString(res.SigKeySeed)
		ok, _, secret := replayCandidate(res, s, sigSeed, state)
		res.SelfCheckSecret = secret
		fmt.Printf("self check: share reproduced=%v secret matches keylog=%v\n",
			ok, secret == res.ClientHSSecret)
		if !ok {
			debugReplay(res, state)
			panic("harness: self check failed, the replay model does not match the implementation")
		}
	}
	h := sha256.Sum256([]byte(res.Transcript))
	fmt.Println("transcript hash", hex.EncodeToString(h[:8]))
	if *out != "" {
		writeJSON(*out, res)
	}
}

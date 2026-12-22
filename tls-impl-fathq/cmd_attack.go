package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"p1/tlsimpl/hedge"
)

type attackResult struct {
	Mode            string  `json:"mode"`
	Bits            uint    `json:"bits"`
	TrueSeed        uint64  `json:"true_seed"`
	AttackerHasShor bool    `json:"attacker_has_signing_key"`
	AttackerHasQSH  bool    `json:"attacker_has_device_secret"`
	Found           bool    `json:"found"`
	FoundSeed       uint64  `json:"found_seed"`
	Guesses         uint64  `json:"guesses"`
	Seconds         float64 `json:"seconds"`
	ShareReproduced bool    `json:"server_key_share_reproduced"`
	SecretMatches   bool    `json:"handshake_traffic_secret_matches_keylog"`
	CannotEvaluate  bool    `json:"attacker_cannot_evaluate_hedge"`
	Workers         int     `json:"workers"`
	Limit           uint64  `json:"limit"`
}

// cmdAttack searches the weak seed space for the state that explains a
// recorded handshake, then confirms the hit by reproducing the server key
// share and the client handshake traffic secret.
func cmdAttack(args []string) {
	fs := flag.NewFlagSet("attack", flag.ExitOnError)
	in := fs.String("in", "", "handshake JSON from the run command")
	shor := fs.Bool("shor", true, "grant the attacker the signing key, as Shor would")
	devsec := fs.Bool("device-secret", false, "grant the attacker the QSH device secret (positive control)")
	limit := fs.Uint64("limit", 0, "candidates to try, 0 for the whole seed space")
	workers := fs.Int("workers", runtime.NumCPU(), "parallel workers")
	out := fs.String("out", "", "output JSON file")
	fs.Parse(args)

	b, err := os.ReadFile(*in)
	must(err)
	var res runResult
	must(json.Unmarshal(b, &res))

	var sigSeed []byte
	if *shor && res.SigKeySeed != "" {
		sigSeed, _ = hex.DecodeString(res.SigKeySeed)
	}
	var state []byte
	if *devsec && res.QSHState != "" {
		state, _ = hex.DecodeString(res.QSHState)
	}
	var sigHash []byte
	if len(sigSeed) == ed25519.SeedSize {
		sigHash = hedge.SigHashFor(ed25519.NewKeyFromSeed(sigSeed))
	}
	wantServerRandom, _ := hex.DecodeString(res.ServerRandom)

	space := uint64(1) << res.Bits
	if *limit > 0 && *limit < space {
		space = *limit
	}

	// without the hedge secret the seed space is irrelevant
	cannot := !canEvaluate(res, sigHash, state)

	var tested atomic.Uint64
	var foundSeed atomic.Uint64
	var found atomic.Bool
	var guessesAt atomic.Uint64

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *workers && !cannot; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			buf := make([]byte, 32)
			for s := uint64(w); s < space; s += uint64(*workers) {
				if found.Load() {
					return
				}
				n := tested.Add(1)
				if candidateFilter1(res, s, sigHash, state, wantServerRandom, buf) {
					if found.CompareAndSwap(false, true) {
						foundSeed.Store(s)
						guessesAt.Store(n)
					}
					return
				}
			}
		}(w)
	}
	wg.Wait()
	elapsed := time.Since(start).Seconds()

	ar := attackResult{
		Mode: res.Mode, Bits: res.Bits, TrueSeed: res.Seed,
		AttackerHasShor: len(sigSeed) > 0, AttackerHasQSH: len(state) > 0,
		Found: found.Load(), FoundSeed: foundSeed.Load(),
		Guesses: guessesAt.Load(), Seconds: elapsed,
		Workers: *workers, Limit: space, CannotEvaluate: cannot,
	}
	if !ar.Found {
		ar.Guesses = tested.Load()
	} else {
		ok, _, secret := replayCandidate(res, ar.FoundSeed, sigSeed, state)
		ar.ShareReproduced = ok
		ar.SecretMatches = ok && secret == res.ClientHSSecret
	}
	if cannot {
		fmt.Println("attacker cannot evaluate the hedge without the secret it is built on")
	}
	fmt.Printf("mode=%s bits=%d shor=%v devsec=%v found=%v seed=%d guesses=%d %.1fs share=%v secret=%v\n",
		ar.Mode, ar.Bits, ar.AttackerHasShor, ar.AttackerHasQSH, ar.Found,
		ar.FoundSeed, ar.Guesses, ar.Seconds, ar.ShareReproduced, ar.SecretMatches)
	if *out != "" {
		writeJSON(*out, ar)
	}
}

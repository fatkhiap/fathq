package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"p1/tlsimpl/hedge"
)

type forwardResult struct {
	Mode           string  `json:"mode"`
	Bits           uint    `json:"bits"`
	Epochs         int     `json:"epochs"`
	TargetEpoch    int     `json:"target_epoch"`
	StateAtCorrupt string  `json:"attacker_state_source"`
	Found          bool    `json:"past_session_recovered"`
	Guesses        uint64  `json:"guesses"`
	Seconds        float64 `json:"seconds"`
	SecretMatches  bool    `json:"handshake_traffic_secret_matches_keylog"`
}

// cmdForward runs several handshakes on one key, then gives the attacker the
// hedge state left after the last one and tries to open the first session.
func cmdForward(args []string) {
	fs := flag.NewFlagSet("forward", flag.ExitOnError)
	mode := fs.String("mode", "qsh", "static|qsh|fathq")
	posControl := fs.Bool("pos-control", false,
		"positive control: give the attacker the hedge state of the target handshake")
	bits := fs.Uint("bits", 20, "entropy of the weak seed, in bits")
	epochs := fs.Int("epochs", 5, "handshakes before the corruption")
	workers := fs.Int("workers", runtime.NumCPU(), "parallel workers")
	out := fs.String("out", "", "output JSON file")
	fs.Parse(args)

	m := modeByName(*mode)
	if m != hedge.ModeQSH && m != hedge.ModeStatic && m != hedge.ModeFATHQ {
		panic("forward: only static, qsh and fathq have a device secret to corrupt")
	}
	cert, sigKey := selfSignedEd25519()
	prov := make([]byte, 32)
	rand.Read(prov)
	state := hedge.RootState(prov)
	if m == hedge.ModeFATHQ {
		state = hedge.FATHQRoot(prov)
	}

	var target runResult
	var targetState []byte
	var counter uint64
	for i := 0; i < *epochs; i++ {
		var sb [4]byte
		rand.Read(sb[:])
		seed := uint64(sb[0])<<24 | uint64(sb[1])<<16 | uint64(sb[2])<<8 | uint64(sb[3])
		seed &= (1 << *bits) - 1
		if seed == 0 {
			seed = 1
		}
		if i == 0 {
			// Positive control: the hedge state just before the target handshake.
			targetState = append([]byte(nil), state...)
		}
		res := runHandshakeWith(m, *bits, seed, state, counter, cert, sigKey)
		res.Epoch = i
		if i == 0 {
			target = res
		}
		switch m {
		case hedge.ModeQSH:
			state = hedge.Ratchet(state)
		case hedge.ModeFATHQ:
			// FATH-Q ratchets inside Read; take the state from the result
			b, err := hex.DecodeString(res.StateAfter)
			if err != nil || len(b) != hedge.XState {
				panic("forward: cannot read the fathq state after the handshake")
			}
			state = b
		default:
			counter += uint64(len(res.ReadSizes))
		}
	}

	// attacker gets the final state; with -pos-control, the target state itself
	attackerState := append([]byte(nil), state...)
	if *posControl {
		attackerState = targetState
	}
	want, _ := hex.DecodeString(target.ServerRandom)

	space := uint64(1) << target.Bits
	var tested atomic.Uint64
	var found atomic.Bool
	var foundSeed atomic.Uint64
	var guessesAt atomic.Uint64
	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < *workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			buf := make([]byte, 32)
			for s := uint64(w); s < space; s += uint64(*workers) {
				if found.Load() {
					return
				}
				n := tested.Add(1)
				if candidateFilter1(target, s, nil, attackerState, want, buf) {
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

	fr := forwardResult{Mode: target.Mode, Bits: target.Bits, Epochs: *epochs, TargetEpoch: 0,
		StateAtCorrupt: stateSource(*posControl, *epochs),
		Found:          found.Load(), Seconds: time.Since(start).Seconds()}
	if fr.Found {
		fr.Guesses = guessesAt.Load()
		ok, _, secret := replayCandidate(target, foundSeed.Load(), nil, attackerState)
		fr.SecretMatches = ok && secret == target.ClientHSSecret
	} else {
		fr.Guesses = tested.Load()
	}
	fmt.Printf("mode=%s epochs=%d target=0 recovered=%v guesses=%d %.1fs secret=%v\n",
		fr.Mode, fr.Epochs, fr.Found, fr.Guesses, fr.Seconds, fr.SecretMatches)
	if *out != "" {
		writeJSON(*out, fr)
	}
	_ = json.Marshal
}

// stateSource records which state the attacker was given.
func stateSource(posControl bool, epochs int) string {
	if posControl {
		return "positive control: hedge state of the target handshake itself"
	}
	return fmt.Sprintf("hedge state after handshake %d", epochs)
}

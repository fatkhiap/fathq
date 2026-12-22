// Hedging cost per handshake in Go rather than Python.
// Does the XOF advantage over HKDF hold up when the primitives are Go's
// optimised implementations instead of Python's hashlib? One handshake is
// three 64-octet draws.
package main

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha3"
	"encoding/binary"
	"encoding/json"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"sort"
	"time"
)

var sink byte

const (
	draws      = 3
	n          = 64
	need       = draws*n + 32
	rounds     = 61
	handshakes = 2000
)

func lp(parts ...[]byte) []byte {
	out := make([]byte, 0, 160)
	var l [4]byte
	for _, p := range parts {
		binary.BigEndian.PutUint32(l[:], uint32(len(p)))
		out = append(out, l[:]...)
		out = append(out, p...)
	}
	return out
}

func xof(data []byte, outLen int) []byte {
	h := sha3.NewSHAKE256()
	h.Write(data)
	b := make([]byte, outLen)
	h.Read(b)
	return b
}

// RFC 8937 as in the paper: HKDF, one Extract and one Expand per draw.
func rfcHkdfPerDraw(sigHash, ros, tag2 []byte) []byte {
	prk, _ := hkdf.Extract(sha3.New256, ros, sigHash)
	out, _ := hkdf.Expand(sha3.New256, prk, string(tag2), n)
	return out
}

// RFC 8937 with HKDF, one draw per session.
func rfcHkdfSession(sigHash, ros, tag2 []byte) []byte {
	prk, _ := hkdf.Extract(sha3.New256, ros, sigHash)
	out, _ := hkdf.Expand(sha3.New256, prk, string(tag2), draws*n)
	return out
}

// RFC 8937 with an XOF, Extract and Expand still two stages.
func rfcXof2(sigHash, ros, tag2 []byte) []byte {
	prk := xof(lp(sigHash, ros), 32)
	return xof(lp(prk, tag2), draws*n)
}

// RFC 8937 with an XOF, merged. The most favourable baseline for RFC 8937.
func rfcXof1(sigHash, ros, tag2 []byte) []byte {
	return xof(lp(sigHash, ros, tag2), draws*n)
}

// QSH as in the paper: two HKDF Expands and a peer hash per draw.
func qshDraw(state, ros, peerBind []byte) ([]byte, []byte) {
	out, _ := hkdf.Expand(sha3.New256, state, string(lp([]byte("coins"), ros, peerBind)), n)
	next, _ := hkdf.Expand(sha3.New256, state, "QSH-v1/ratchet", 32)
	return out, next
}

// FATH-Q: one SHAKE256 call for the coins and the next state.
func fathqSession(state, ros, peerBind []byte) ([]byte, []byte) {
	out := xof(lp([]byte("FATHQ-v1"), []byte("sesi"), state, ros, peerBind), need)
	return out[:draws*n], out[draws*n:]
}

type row struct {
	Name   string    `json:"name"`
	Median float64   `json:"median_us"`
	Min    float64   `json:"min_us"`
	Rounds []float64 `json:"rounds_us"`
}

func median(v []float64) float64 {
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	return s[len(s)/2]
}

func main() {
	sigHash := make([]byte, 32)
	state := make([]byte, 32)
	ros := make([]byte, 32)
	peerBind := make([]byte, 32)
	rand.Read(sigHash)
	rand.Read(state)
	rand.Read(ros)
	rand.Read(peerBind)
	tag2 := make([]byte, 8)

	modes := []string{"rfc8937_hkdf_per_draw", "rfc8937_hkdf_per_session",
		"rfc8937_xof_2stage", "rfc8937_xof_merged", "qsh_hkdf", "fathq"}

	run := func(mode string) float64 {
		st := append([]byte(nil), state...)
		t0 := time.Now()
		for i := 0; i < handshakes; i++ {
			binary.BigEndian.PutUint64(tag2, uint64(i))
			// Every mode feeds one output octet into a global sink so the
			// compiler cannot drop the work. Without it a mode whose result
			// is unused could look cheaper than one whose result is used.
			var c []byte
			switch mode {
			case "rfc8937_hkdf_per_draw":
				for d := 0; d < draws; d++ {
					c = rfcHkdfPerDraw(sigHash, ros, tag2)
					sink ^= c[0]
				}
			case "rfc8937_hkdf_per_session":
				c = rfcHkdfSession(sigHash, ros, tag2)
				sink ^= c[0]
			case "rfc8937_xof_2stage":
				c = rfcXof2(sigHash, ros, tag2)
				sink ^= c[0]
			case "rfc8937_xof_merged":
				c = rfcXof1(sigHash, ros, tag2)
				sink ^= c[0]
			case "qsh_hkdf":
				for d := 0; d < draws; d++ {
					c, st = qshDraw(st, ros, peerBind)
					sink ^= c[0]
				}
			case "fathq":
				c, st = fathqSession(st, ros, peerBind)
				sink ^= c[0]
			}
		}
		return float64(time.Since(t0).Nanoseconds()) / float64(handshakes) / 1000.0
	}

	for _, m := range modes { // warm-up
		run(m)
	}
	per := map[string][]float64{}
	order := append([]string(nil), modes...)
	rr := mrand.New(mrand.NewPCG(20261220, 7))
	for r := 0; r < rounds; r++ {
		rr.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		for _, m := range order {
			per[m] = append(per[m], run(m))
		}
	}

	var out []row
	for _, m := range modes {
		v := per[m]
		s := append([]float64(nil), v...)
		sort.Float64s(s)
		out = append(out, row{m, median(v), s[0], v})
		fmt.Printf("%-26s median %7.3f us   min %7.3f us\n", m, median(v), s[0])
	}
	fmt.Println("\nagainst rfc8937_xof_merged:")
	for _, m := range modes {
		if m == "rfc8937_xof_merged" {
			continue
		}
		d := make([]float64, len(per[m]))
		pos := 0
		for i := range d {
			d[i] = per[m][i] - per["rfc8937_xof_merged"][i]
			if d[i] > 0 {
				pos++
			}
		}
		fmt.Printf("  %-24s %+7.3f us   positive %d/%d\n", m, median(d), pos, len(d))
	}
	f, _ := os.Create("../results/bench_go.json")
	json.NewEncoder(f).Encode(map[string]any{
		"note":                 "microseconds per handshake in Go, hedging only, three 64-octet draws",
		"handshakes_per_round": handshakes,
		"rounds":               rounds,
		"rows":                 out,
	})
	f.Close()
	fmt.Println("written: results/bench_go.json")
}

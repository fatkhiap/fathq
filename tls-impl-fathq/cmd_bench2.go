package main

// Like-for-like handshake benchmark: RFC 8937 with the cached signature (and an
// uncached worst case), the QSH and static hedges with their state updates and
// durable writes timed, setup outside the timed region, variant order permuted
// per round.

import (
	"crypto/rand"
	"crypto/tls"
	"flag"
	"fmt"
	mrand "math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"sort"
	"time"

	"p1/tlsimpl/hedge"
)

type variant struct {
	Name     string
	Mode     hedge.Mode
	CacheSig bool
	Ratchet  bool
	Persist  bool
}

type bench2Row struct {
	Variant  string  `json:"variant"`
	Runs     int     `json:"runs"`
	MedianMS float64 `json:"median_ms"`
	MinMS    float64 `json:"min_ms"`
	P90MS    float64 `json:"p90_ms"`
	// Paired against the honest handshake of the same round.
	PairedMedianMS float64 `json:"paired_median_diff_ms"`
	PairedQ1MS     float64 `json:"paired_q1_diff_ms"`
	PairedQ3MS     float64 `json:"paired_q3_diff_ms"`
	PairedCILowMS  float64 `json:"paired_median_ci95_low_ms"`
	PairedCIHighMS float64 `json:"paired_median_ci95_high_ms"`
	SignPositive   int     `json:"sign_test_positive"`
	SignNegative   int     `json:"sign_test_negative"`
	SignP          float64 `json:"sign_test_p"`
}

// handshakeOnly runs one TLS 1.3 handshake over net.Pipe; nothing else is timed.
func handshakeOnly(cert tls.Certificate, reader *hedge.Reader) {
	serverCfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		Rand:                   reader,
		SessionTicketsDisabled: true,
	}
	clientCfg := &tls.Config{
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
		ServerName:         "p1.example",
	}
	c0, s0 := net.Pipe()
	done := make(chan error, 1)
	go func() {
		sc := tls.Server(s0, serverCfg)
		if err := sc.Handshake(); err != nil {
			s0.Close()
			c0.Close()
			fmt.Fprintln(os.Stderr, "server handshake error:", err)
			done <- err
			return
		}
		sc.Write([]byte("ok"))
		done <- nil
	}()
	cc := tls.Client(c0, clientCfg)
	must(cc.Handshake())
	buf := make([]byte, 2)
	cc.Read(buf)
	must(<-done)
	// close the pipe, not the TLS conn: close_notify would block on net.Pipe
	c0.Close()
	s0.Close()
}

// persistState writes the state durably: temp file, fsync, rename, fsync dir.
func persistState(dir string, b []byte) {
	tmp := filepath.Join(dir, "state.tmp")
	f, err := os.Create(tmp)
	must(err)
	_, err = f.Write(b)
	must(err)
	must(f.Sync())
	must(f.Close())
	must(os.Rename(tmp, filepath.Join(dir, "state.bin")))
	d, err := os.Open(dir)
	must(err)
	must(d.Sync())
	must(d.Close())
}

func cmdBench2(args []string) {
	fs := flag.NewFlagSet("bench2", flag.ExitOnError)
	runs := fs.Int("runs", 500, "rounds; every variant runs once per round")
	out := fs.String("out", "", "output JSON file")
	dir := fs.String("statedir", "", "directory for the durable state file (default: a temporary one)")
	fs.Parse(args)

	if *dir == "" {
		d, err := os.MkdirTemp("", "qsh-state")
		must(err)
		defer os.RemoveAll(d)
		*dir = d
	}

	variants := []variant{
		{Name: "honest", Mode: hedge.ModeHonest},
		{Name: "weak", Mode: hedge.ModeWeak},
		{Name: "rfc8937_cached", Mode: hedge.ModeRFC8937, CacheSig: true},
		{Name: "rfc8937_uncached", Mode: hedge.ModeRFC8937},
		{Name: "static", Mode: hedge.ModeStatic},
		{Name: "static_durable", Mode: hedge.ModeStatic, Persist: true},
		{Name: "qsh_volatile", Mode: hedge.ModeQSH, Ratchet: true},
		{Name: "qsh_durable", Mode: hedge.ModeQSH, Ratchet: true, Persist: true},
		{Name: "fathq_volatile", Mode: hedge.ModeFATHQ},
		{Name: "fathq_durable", Mode: hedge.ModeFATHQ, Persist: true},
	}

	// prepared once, outside the timed region
	cert, sigKey := selfSignedEd25519()
	prov := make([]byte, 32)
	rand.Read(prov)
	cachedSig := hedge.SigHashFor(sigKey)
	root := hedge.RootState(prov)
	// one live state per variant so the ratchet advances across rounds
	live := map[string][]byte{"qsh_volatile": append([]byte(nil), root...), "qsh_durable": append([]byte(nil), root...)}
	counter := map[string]uint64{"static": 0, "static_durable": 0}

	steal0, total0 := machineLoad()
	samples := map[string][]float64{}
	order := mrand.New(mrand.NewPCG(20261218, 2))

	for round := 0; round < *runs; round++ {
		perm := order.Perm(len(variants))
		for _, pi := range perm {
			v := variants[pi]
			r := &hedge.Reader{Mode: v.Mode}
			switch v.Mode {
			case hedge.ModeHonest:
				r.OS = rand.Reader
			default:
				r.OS = hedge.NewWeakStream(uint64(round)+1, 20)
			}
			switch {
			case v.Mode == hedge.ModeRFC8937 && v.CacheSig:
				r.SigHash = cachedSig
			case v.Mode == hedge.ModeRFC8937:
				r.SigKey = sigKey
			case v.Mode == hedge.ModeStatic:
				r.State = root
				r.Counter = counter[v.Name]
			case v.Mode == hedge.ModeQSH:
				r.State = live[v.Name]
			case v.Mode == hedge.ModeFATHQ:
				// FATH-Q ratchets inside Read; carry the state left after the handshake
				if live[v.Name] == nil {
					live[v.Name] = hedge.FATHQRoot(prov)
				}
				r.State = live[v.Name]
			}

			t0 := time.Now()
			handshakeOnly(cert, r)
			if v.Ratchet {
				next := hedge.Ratchet(r.State)
				if v.Persist {
					persistState(*dir, next)
				}
				live[v.Name] = next
			}
			if v.Mode == hedge.ModeFATHQ {
				live[v.Name] = r.State
				if v.Persist {
					persistState(*dir, r.State)
				}
			}
			if v.Mode == hedge.ModeStatic {
				counter[v.Name] = r.Counter
				if v.Persist {
					var c [8]byte
					for i := 0; i < 8; i++ {
						c[i] = byte(r.Counter >> (8 * (7 - i)))
					}
					persistState(*dir, c[:])
				}
			}
			samples[v.Name] = append(samples[v.Name], time.Since(t0).Seconds()*1000)
		}
	}

	var rows []bench2Row
	for _, v := range variants {
		s := samples[v.Name]
		w := append([]float64(nil), s...)
		sort.Float64s(w)
		row := bench2Row{Variant: v.Name, Runs: len(w),
			MedianMS: w[len(w)/2], MinMS: w[0], P90MS: w[(len(w)*9)/10]}
		d := make([]float64, 0, len(s))
		for i, x := range s {
			d = append(d, x-samples["honest"][i])
		}
		sort.Float64s(d)
		row.PairedMedianMS = d[len(d)/2]
		row.PairedQ1MS = d[len(d)/4]
		row.PairedQ3MS = d[(len(d)*3)/4]
		if v.Name != "honest" {
			row.PairedCILowMS, row.PairedCIHighMS = bootCIMedian(d, 20000)
			row.SignPositive, row.SignNegative, row.SignP = signTest(d)
		}
		rows = append(rows, row)
		fmt.Printf("%-17s runs=%d median=%.3f min=%.3f p90=%.3f ms paired median=%+.3f (q1 %+.3f, q3 %+.3f, ci95 %+.3f..%+.3f, sign %d+/%d- p=%.4f)\n",
			row.Variant, row.Runs, row.MedianMS, row.MinMS, row.P90MS,
			row.PairedMedianMS, row.PairedQ1MS, row.PairedQ3MS,
			row.PairedCILowMS, row.PairedCIHighMS, row.SignPositive, row.SignNegative, row.SignP)
	}
	steal1, total1 := machineLoad()
	stealPct := 0.0
	if total1 > total0 {
		stealPct = float64(steal1-steal0) / float64(total1-total0) * 100
	}
	fmt.Printf("machine: steal %.4f%% of all jiffies during the measurement\n", stealPct)
	if *out != "" {
		writeJSON(*out, map[string]any{"rows": rows, "steal_percent": stealPct,
			"protocol": "certificate, key and cached signature prepared once outside the timed region; variant order permuted per round; QSH ratchet and the durable state write inside the timed region",
			"note":     "shared virtual machine; steal time recorded for honesty"})
	}
}

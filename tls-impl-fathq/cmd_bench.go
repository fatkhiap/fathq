package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"p1/tlsimpl/hedge"
)

type benchRow struct {
	Mode      string  `json:"mode"`
	Runs      int     `json:"runs"`
	MedianMS  float64 `json:"median_ms"`
	MinMS     float64 `json:"min_ms"`
	P90MS     float64 `json:"p90_ms"`
	OverheadP float64 `json:"overhead_percent_vs_stock_by_min"`
	// paired against the honest run of the same round
	PairedMedianMS float64 `json:"paired_median_diff_ms"`
	PairedQ1MS     float64 `json:"paired_q1_diff_ms"`
	PairedQ3MS     float64 `json:"paired_q3_diff_ms"`
	// bootstrap 95% CI for the median difference and a two-sided sign test
	PairedCILowMS  float64 `json:"paired_median_ci95_low_ms"`
	PairedCIHighMS float64 `json:"paired_median_ci95_high_ms"`
	SignPositive   int     `json:"sign_test_positive"`
	SignNegative   int     `json:"sign_test_negative"`
	SignP          float64 `json:"sign_test_p"`
}

// bootCIMedian returns a percentile bootstrap interval for the median of d.
func bootCIMedian(d []float64, iters int) (float64, float64) {
	src := mrand.New(mrand.NewPCG(20261215, 1))
	meds := make([]float64, 0, iters)
	buf := make([]float64, len(d))
	for i := 0; i < iters; i++ {
		for j := range buf {
			buf[j] = d[src.IntN(len(d))]
		}
		sort.Float64s(buf)
		meds = append(meds, buf[len(buf)/2])
	}
	sort.Float64s(meds)
	return meds[iters/40], meds[iters-iters/40-1]
}

// signTest returns the counts and the exact two-sided p value.
func signTest(d []float64) (int, int, float64) {
	pos, neg := 0, 0
	for _, x := range d {
		if x > 0 {
			pos++
		} else if x < 0 {
			neg++
		}
	}
	n := pos + neg
	if n == 0 {
		return pos, neg, 1
	}
	k := pos
	if neg < pos {
		k = neg
	}
	// log space to avoid overflow
	logSum := math.Inf(-1)
	for i := 0; i <= k; i++ {
		lc, _ := math.Lgamma(float64(n) + 1)
		li, _ := math.Lgamma(float64(i) + 1)
		lni, _ := math.Lgamma(float64(n-i) + 1)
		term := lc - li - lni
		if logSum == math.Inf(-1) {
			logSum = term
		} else if term > logSum {
			logSum = term + math.Log1p(math.Exp(logSum-term))
		} else {
			logSum = logSum + math.Log1p(math.Exp(term-logSum))
		}
	}
	p := 2 * math.Exp(logSum-float64(n)*math.Ln2)
	if p > 1 {
		p = 1
	}
	return pos, neg, p
}

// machineLoad reports steal and total jiffies.
func machineLoad() (steal, total int64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0
	}
	line := strings.SplitN(string(b), "\n", 2)[0]
	f := strings.Fields(line)
	for i := 1; i < len(f); i++ {
		v, _ := strconv.ParseInt(f[i], 10, 64)
		total += v
		if i == 8 {
			steal = v
		}
	}
	return steal, total
}

// cmdBench times whole handshakes; the minimum is used for the overhead.
func cmdBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	runs := fs.Int("runs", 200, "handshakes per mode")
	out := fs.String("out", "", "output JSON file")
	fs.Parse(args)

	steal0, total0 := machineLoad()
	modes := []hedge.Mode{hedge.ModeHonest, hedge.ModeWeak, hedge.ModeRFC8937, hedge.ModeStatic, hedge.ModeQSH}
	samples := map[string][]float64{}
	prov := make([]byte, 32)
	rand.Read(prov)

	for round := 0; round < *runs; round++ {
		for _, m := range modes {
			var state []byte
			if m == hedge.ModeQSH || m == hedge.ModeStatic {
				state = hedge.RootState(prov)
			}
			t0 := time.Now()
			runHandshake(m, 20, uint64(round)+1, state)
			samples[m.String()] = append(samples[m.String()], time.Since(t0).Seconds()*1000)
		}
	}

	var rows []benchRow
	base := 0.0
	for _, m := range modes {
		v := append([]float64(nil), samples[m.String()]...)
		sort.Float64s(v)
		row := benchRow{Mode: m.String(), Runs: len(v),
			MedianMS: v[len(v)/2], MinMS: v[0], P90MS: v[(len(v)*9)/10]}
		if m == hedge.ModeHonest {
			base = row.MinMS
		}
		row.OverheadP = (row.MinMS/base - 1) * 100
		d := make([]float64, 0, len(samples[m.String()]))
		for i, x := range samples[m.String()] {
			d = append(d, x-samples[hedge.ModeHonest.String()][i])
		}
		sort.Float64s(d)
		row.PairedMedianMS = d[len(d)/2]
		row.PairedQ1MS = d[len(d)/4]
		row.PairedQ3MS = d[(len(d)*3)/4]
		if m != hedge.ModeHonest {
			row.PairedCILowMS, row.PairedCIHighMS = bootCIMedian(d, 20000)
			row.SignPositive, row.SignNegative, row.SignP = signTest(d)
		}
		rows = append(rows, row)
		fmt.Printf("%-8s runs=%d median=%.3f min=%.3f p90=%.3f ms overhead=%.2f%% paired median=%+.3f ms (q1 %+.3f, q3 %+.3f, ci95 %+.3f..%+.3f, sign %d+/%d- p=%.4f)\n",
			row.Mode, row.Runs, row.MedianMS, row.MinMS, row.P90MS, row.OverheadP,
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
			"note": "shared virtual machine; steal time recorded for honesty"})
	}
}

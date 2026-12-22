# FATH-Q

Code and raw results for the paper *Randomness Hedging that Collapses Against a
Quantum Adversary: An Analysis of RFC 8937 in Hybrid TLS 1.3 and a
Forward-Secure Replacement* (Fatkhi Arif Pratama).

RFC 8937 hedges a weak RNG with a deterministic signature under a long-term
key. If that key is classical, a quantum attacker recovers it and the coins of
past weak-RNG sessions become guessable. FATH-Q replaces the signature with a
ratcheted symmetric state:

```
S_0     = SHAKE256(lp("FATHQ-v1", "root", seed), 32)
out     = SHAKE256(lp("FATHQ-v1", "sesi", S_i, r_os, pb), 3*64 + 32)
coins   = out[:192]
S_{i+1} = out[192:]          # S_i is erased
```

`lp` prefixes every field with its length as four big-endian octets, and `pb`
is the peer's 32-octet handshake random. The label `"sesi"` is part of the
published specification and is kept as is. After `fork()` the child re-keys
with `SHAKE256(lp(DOM, "fork", S, pid), 32)`; callers that share one instance
across threads need a lock.

This is research code. It is not constant-time and not meant for production.

## Layout

| Path | Contents |
|---|---|
| `fathq/` | FATH-Q prototype (`fathq.py`), attacks, SP 800-22 tests, known-answer vectors, Python benchmarks, Go microbenchmark (`gobench/`) |
| `qsh/` | Earlier constructions kept as baselines and the experiment A proof of concept (`poc2.py`) |
| `tls-impl-fathq/` | Real TLS 1.3 harness on Go `crypto/tls` with X25519MLKEM768; see its README |
| `hhk.py`, `sts.py` | Hybrid KEM used by the experiments; 12 SP 800-22 statistics |
| `reference/` | Raw results cited in the paper |
| `compare.py` | Compares your results with `reference/` |

## Setup

- Python 3.12 to 3.14 with the packages in `requirements.txt`
- Go 1.27.5 exactly (the harness patches two files of its standard library)

```
python3 -m venv ~/venv-fathq
source ~/venv-fathq/bin/activate
pip install -r requirements.txt
```

## Running

```
bash run-all.sh                    # Python tests, about 6 minutes on 4 cores
bash run-all.sh --with-go          # plus Go known-answer test, microbenchmark, TLS harness
bash run-all.sh --with-go --repeat # plus 200 runs of the statistical detectors
bash run-all.sh --with-go --poc2   # plus experiment A (about 7 more minutes)
python3 compare.py
```

`compare.py` marks each row SAME, DIFF, INFO (timings, expected to differ) or
CHECK (a thin statistical result). Pass/fail outcomes, the known-answer
vectors and the seeded randomness streams must match exactly: a clean run
gives DIFF 0.

Individual steps can be run from `fathq/`, for example
`python3 test_fathq.py`, `python3 attack_fathq.py`, `python3 kat_fathq.py`.

## Notes on the tests

- Simulated: Shor's algorithm (brute-force discrete log in a 20-bit group)
  and RNG failure (an RNG fixed by a 16- to 24-bit seed). Real: ML-KEM-768,
  X25519, the KDFs and every hedge.
- The statistical detectors in `attack_fathq.py` use thresholds with a false
  alarm rate of at most 0.001 per detector; the timing test is a dudect-style
  Welch t test with a deliberately leaky control.
- `sts.py` is our own implementation of 10 of the 15 SP 800-22 tests. It is
  checked against the worked examples of SP 800-22 Rev 1a (`validate_sts.py`,
  17 of 17) and calibrated on 1,000 random sequences (`calibrate_sts.py`).
- Timings were taken on shared or virtual machines and depend on the disk for
  the durable variants.

## License

MIT, see `LICENSE`. The two files in `tls-impl-fathq/_stdpatch/` are modified
copies of the Go standard library and stay under Go's BSD-style license
(https://go.dev/LICENSE).

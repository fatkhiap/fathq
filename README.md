# FATH-Q

Code and raw results for the paper *RFC 8937 Randomness Hedging Against a
Record-Now, Decrypt-Later Adversary, and a Forward-Secure Alternative*
(Fatkhi Arif Pratama).

RFC 8937 hedges a weak RNG with a deterministic signature under a long-term
key. If that key is classical, a quantum attacker recovers it and the coins of
past weak-RNG sessions become guessable. FATH-Q replaces the signature with a
ratcheted symmetric state, one KMACXOF256 call per session:

```
S_0     = SHAKE256(lp("FATHQ-v2", "root", seed), 256)
out     = KMACXOF256(key = S_i, X = lp("sesi", r_os, pb), L = 192 + 256, S = "FATHQ-v2")
coins   = out[:192]
S_{i+1} = out[192:]          # S_i is erased
```

`lp` prefixes every field with its length as four big-endian octets, and `pb`
is the peer's 32-octet handshake random. The state is 256 octets so that it is
longer than the 136-octet rate, which the post-quantum PRF bound for KMAC
(Hosoyamada, ASIACRYPT 2025, Theorem 7) needs. Every call uses the same
customization string; the labels go in `X`. After `fork()` the child re-keys
with `KMACXOF256(S, lp("fork", pid), 256, "FATHQ-v2")`; callers that share one
instance across threads need a lock.

The earlier version, SHAKE256 with a 32-octet state, is commit `7ef5c12`. Check it
out to reproduce the earlier preprint.

This is research code. It is not constant-time and not meant for production.

## Layout

| Path | Contents |
|---|---|
| `fathq/` | FATH-Q prototype (`fathq.py`, with KMAC in `kmac.py`), attacks, SP 800-22 tests, known-answer vectors, Python benchmarks, Go microbenchmark (`gobench/`) |
| `qsh/` | Earlier constructions kept as baselines and the experiment A proof of concept (`poc2.py`) |
| `tls-impl-fathq/` | Real TLS 1.3 harness on Go `crypto/tls` with X25519MLKEM768; see its README |
| `hhk.py`, `sts.py` | Hybrid KEM used by the experiments; 12 SP 800-22 statistics |
| `reference/` | Raw results cited in the paper |
| `run-v2.sh` | Tests of the current construction |
| `run-all.sh`, `compare.py` | Full run and comparison for the earlier version |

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
bash run-v2.sh
```

This runs the known-answer vectors (the KMAC256 samples of NIST SP 800-185, and
Python against Go), the property tests, the fork and concurrency attacks, the
seed attack, the forward-security test on real TLS 1.3 handshakes, and the two
cost measurements, and writes `log/SUMMARY.txt`. Every row except the two cost
rows must say PASS. The cost rows are timings and differ between machines.

Individual steps can be run from `fathq/`, for example
`python3 test_fathq.py`, `python3 attack_fathq.py`, `python3 kat_fathq.py`.

The RFC 8937 attack (experiment A and the TLS attack) does not involve FATH-Q
and is unchanged. `run-all.sh` and `compare.py` were written for the earlier
version; with the current code the FATH-Q rows of `compare.py` differ from
`reference/` by design.

## Reference results

The files under `reference/` for the known-answer vectors, `attack_fathq`,
`attack_seed`, the Go microbenchmark, the forward-security runs and the
handshake benchmark come from the current construction. The SP 800-22 results
(`randomness_fathq*.json`), `poc3.json`, `attack_fathq_repeat.json`,
`bench_fathq.json`, `bench_block.json`, `bench_durable.json` and
`hs_fathq_16.json` come from the earlier version.

## Notes on the tests

- Simulated: Shor's algorithm (brute-force discrete log in a 20-bit group)
  and RNG failure (an RNG fixed by a 16- to 24-bit seed). Real: ML-KEM-768,
  X25519, the KDFs and every hedge.
- The statistical detectors in `attack_fathq.py` use thresholds with a false
  alarm rate of at most 0.001 per detector; the timing test is a dudect-style
  Welch t test. Its control plants a busy-wait of 2 percent of a median
  session, measured on the machine before the test, and the test must detect it.
- `sts.py` is our own implementation of 10 of the 15 SP 800-22 tests. It is
  checked against the worked examples of SP 800-22 Rev 1a (`validate_sts.py`,
  17 of 17) and calibrated on 1,000 random sequences (`calibrate_sts.py`).
- Timings were taken on shared or virtual machines and depend on the disk for
  the durable variants.

## License

MIT, see `LICENSE`. The two files in `tls-impl-fathq/_stdpatch/` are modified
copies of the Go standard library and stay under Go's BSD-style license
(https://go.dev/LICENSE).

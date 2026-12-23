# FATH-Q on a real TLS stack (Go crypto/tls)

This harness runs real TLS 1.3 handshakes with the hybrid group
`X25519MLKEM768` under the server randomness modes compared in the paper, then
repeats the attack and the forward-security test on the real transcripts.

## Build and run

```
bash run-tls.sh            # build, attack, forward, bench
bash run-tls.sh build      # or one step at a time
```

`run-tls.sh` writes `overlay.json` for the location of Go and of this folder
on your machine. The individual commands are:

```
go build -overlay=overlay.json -o tlsimpl .
./tlsimpl run     -mode rfc8937 -bits 20 -out results/hs.json
./tlsimpl attack  -in results/hs.json -out results/atk.json
./tlsimpl forward -mode fathq -bits 16 -epochs 3 -out results/fwd.json
./tlsimpl bench2  -runs 2000 -out results/bench_handshake_fathq.json
```

Go version: 1.27.5. No third-party packages.

## Why `crypto/tls` is patched

Since Go 1.26, `crypto/internal/rand.CustomReader` ignores an `io.Reader`
supplied by the application unless GODEBUG `cryptocustomrand=1` is set, and
even then it calls `randutil.MaybeReadByte`, which swallows one byte from that
reader half of the time so its output cannot be reproduced. As a result
`tls.Config.Rand` does not control ECDH key generation, and ML-KEM takes its
coins straight from `crypto/rand`.

The harness therefore patches two standard-library files through the Go
toolchain's own `-overlay` mechanism, so the Go installation is not modified.
The patched copies are in `_stdpatch/` (the leading underscore keeps the
module from treating it as a package).

1. `key_schedule.go`
   - `ecdhKeyExchange.serverSharedSecret`: when the reader is a hedge reader,
     the X25519 scalar is read straight from it (32 bytes, no other
     processing) instead of through `curve.GenerateKey`.
   - `hybridKeyExchange.serverSharedSecret`: the ML-KEM-768 encapsulation
     coins also come from that reader, through `EncapsulateInternal` in the
     FIPS 140-3 module.
   - `P1HedgedEncapsulate` is added as a hook so the attack program can
     replay one candidate without reimplementing ML-KEM.
2. `handshake_server_tls13.go`
   - Before the key share is created, the client's key share and random are
     passed to the hedge reader; this is the peer binding.

What is patched is **how the implementation consumes RNG output**, not the
protocol. The handshakes are ordinary TLS 1.3: the client is unmodified
`crypto/tls`.

## Randomness modes

| Mode | Source of the coins |
|---|---|
| `honest` | `crypto/rand` |
| `weak` | an RNG seeded with `e` bits, no hedge |
| `rfc8937` | `Expand(Extract(H(Sig(sk, tag1)), G(L)), tag2, n)`, `sk` is the certificate's Ed25519 key |
| `static` | `Expand(K, lp("coins", r_os, counter), n)`, as in Appendix B of the Sullivan draft |
| `qsh` | `Expand(H_i, lp("coins", r_os, peer_bind, i), n)`, then `H_i` is ratcheted |
| `fathq` | `KMACXOF256(K = S_i, X = lp("sesi", r_os, pb), S = "FATHQ-v2")`, 256-octet state: coins and the next state `S_{i+1}` in one call |

## Read layout

With session tickets off, the server reads exactly three times 32 bytes, in
order: the server random, the X25519 scalar, then the ML-KEM coins. This layout
is a public property of the implementation, so the attacker can mirror it; it
is not secret.

Session tickets are off because with tickets on, Go derives two 32-byte ticket
keys from `Config.Rand` on the first handshake of a `Config`, which has nothing
to do with the key share.

## How an attack is verified

The attacker only uses public transcript data, namely both randoms and both
key shares, plus whatever the threat model hands over: the signing key for
RFC 8937, or the device secret for the positive control. Filters run
cheapest first:

1. the server random, the 32 bytes read before the peer binding;
2. the X25519 public key inside the server key share;
3. the ML-KEM ciphertext, which also yields the shared secret.

On a match the program derives `client_handshake_traffic_secret` from the
shared secret and the ClientHello..ServerHello transcript and compares it byte
for byte with the value written by the `KeyLogWriter` of the real Go
connection. That equality is the evidence that a real handshake key was
recovered.

## Harness limits

- Only the server side is hedged, since it encapsulates and holds the
  long-term key.
- Only X25519MLKEM768 and TLS_AES_128_GCM_SHA256; both are checked on every
  handshake and the program stops if anything else is negotiated.
- Connections run over `net.Pipe`, not a network, so the timings carry no
  network cost.
- There is no C implementation on OpenSSL yet.

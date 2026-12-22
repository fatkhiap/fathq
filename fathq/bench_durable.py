"""C3 cost per handshake including its share of the durable state write."""
import json
import os
import shutil
import statistics
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, HERE)
import qsh as qshmod      # noqa: E402
import srh                # noqa: E402

DRAWS, N = 3, 64
ROUNDS, SESSIONS = 31, 400
PB = srh.peer_bind(b'pk' * 100, b'nonce' * 6)


def measure(make, d):
    h = make(d)
    t0 = time.perf_counter()
    for _ in range(SESSIONS):
        if getattr(h, 'per_session', False):
            h.begin_session(os.urandom, PB)
        for _ in range(DRAWS):
            h.coins(os.urandom, PB, N)
    return (time.perf_counter() - t0) / SESSIONS * 1e6


def main():
    signer = qshmod.ToySchnorr(bits=20, seed=b'v3-dur')
    seed = bytes(range(32))
    modes = {
        'rfc8937_session': lambda d: srh.HedgeRFC8937Session(signer, draws=DRAWS, n=N),
        'c2_no_write': lambda d: srh.HedgeC2Session(seed, draws=DRAWS, n=N),
    }
    for k in (1, 8, 64, 256):
        modes['c3_k%d' % k] = (lambda k: lambda d: srh.HedgeC3Checkpoint(
            seed, draws=DRAWS, n=N, k=k,
            store_path=os.path.join(d, 'state_k%d.bin' % k)))(k)

    d = tempfile.mkdtemp()
    try:
        for f in modes.values():          # warm-up
            measure(f, d)
        runs = {k: [] for k in modes}
        for _ in range(ROUNDS):
            for k, f in modes.items():
                runs[k].append(measure(f, d))
    finally:
        shutil.rmtree(d)

    med = {k: round(statistics.median(v), 2) for k, v in runs.items()}
    base = med['rfc8937_session']
    out = {
        'note': ('microseconds per handshake: hedging only, plus the share '
                 'of the durable write that falls on that handshake'),
        'protocol': {'draws_per_handshake': DRAWS, 'octets': N,
                     'sessions_per_round': SESSIONS, 'rounds': ROUNDS,
                     'write': 'temporary file, fsync, rename, fsync of the directory'},
        'us_per_handshake': med,
        'diff_vs_rfc8937_session': {k: round(v - base, 2) for k, v in med.items()},
    }
    os.makedirs(os.path.join(HERE, 'results'), exist_ok=True)
    p = os.path.join(HERE, 'results', 'bench_durable.json')
    json.dump(out, open(p, 'w'), indent=1, ensure_ascii=False)
    for k in med:
        print('%-16s %8.2f us   diff %+8.2f' % (k, med[k], med[k] - base))
    print('written:', p)


if __name__ == '__main__':
    main()

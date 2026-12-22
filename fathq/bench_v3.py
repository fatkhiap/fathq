"""Paired hedging cost per handshake for the C1/C2/C3 candidates."""
import json
import math
import os
import random
import statistics
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, HERE)

import qsh as qshmod          # noqa: E402
import srh                    # noqa: E402

DRAWS = 3
N = 64
ROUNDS = 61
HANDSHAKES = 200
BASE = 'rfc8937_cached'


def steal_percent():
    try:
        with open('/proc/stat') as f:
            parts = f.readline().split()
        vals = [int(x) for x in parts[1:]]
        return 100.0 * vals[7] / sum(vals) if len(vals) > 7 else 0.0
    except Exception:
        return float('nan')


def make(kind, signer, seed):
    if kind == 'rfc8937_cached':
        return qshmod.HedgeRFC8937(signer, cache_sig=True)
    if kind == 'static':
        return qshmod.HedgeStatic(seed)
    if kind == 'qsh':
        return qshmod.HedgeQSH(seed)
    if kind == 'c1_fold':
        return srh.HedgeC1Fold(seed)
    if kind == 'c2_session':
        return srh.HedgeC2Session(seed, draws=DRAWS, n=N)
    if kind == 'rfc8937_session':
        return srh.HedgeRFC8937Session(signer, draws=DRAWS, n=N)
    if kind == 'c2_lite':
        return srh.HedgeC2Lite(seed, draws=DRAWS, n=N)
    raise ValueError(kind)


MODES = ['rfc8937_cached', 'rfc8937_session', 'static', 'qsh',
         'c1_fold', 'c2_session', 'c2_lite']


def one_round(hedges, pbs, rng):
    out = {}
    order = list(MODES)
    random.shuffle(order)
    for kind in order:
        h = hedges[kind]
        t0 = time.perf_counter()
        for j in range(HANDSHAKES):
            pb = pbs[j % len(pbs)]
            if getattr(h, 'per_session', False):
                h.begin_session(rng, pb)
            for _ in range(DRAWS):
                h.coins(rng, pb, N)
        out[kind] = (time.perf_counter() - t0) / HANDSHAKES * 1e6
    return out


def main():
    random.seed(20261220)
    signer = qshmod.ToySchnorr(bits=20, seed=b'v3-bench')
    seed = bytes(range(32))
    rng = os.urandom
    pbs = [srh.peer_bind(os.urandom(1216), os.urandom(32)) for _ in range(16)]

    st0 = steal_percent()
    hedges = {k: make(k, signer, seed) for k in MODES}
    one_round(hedges, pbs, rng)          # warm-up

    per_round = {k: [] for k in MODES}
    for _ in range(ROUNDS):
        hedges = {k: make(k, signer, seed) for k in MODES}
        r = one_round(hedges, pbs, rng)
        for k in MODES:
            per_round[k].append(r[k])
    st1 = steal_percent()

    med = {k: round(statistics.median(v), 2) for k, v in per_round.items()}

    def paired(a, b):
        d = [x - y for x, y in zip(per_round[a], per_round[b])]
        rnd = random.Random(1234)          # bootstrap CI for the median difference
        boots = sorted(statistics.median(rnd.choices(d, k=len(d))) for _ in range(10000))
        pos = sum(1 for x in d if x > 0)
        neg = sum(1 for x in d if x < 0)
        n = pos + neg                      # two-sided sign test
        c = float(sum(math.comb(n, i) for i in range(min(pos, neg) + 1)))
        pval = min(1.0, 2.0 * c / (2.0 ** n)) if n else 1.0
        return {'median': round(statistics.median(d), 2),
                'ci95': [round(boots[249], 2), round(boots[9750], 2)],
                'rounds_positive': pos, 'rounds_negative': neg,
                'of': len(d), 'sign_test_p': round(pval, 6)}

    res = {
        'note': 'hedging cost of one handshake (three 64-octet draws), microseconds',
        'protocol': {
            'draws_per_handshake': DRAWS,
            'octets_per_draw': N,
            'handshakes_per_round': HANDSHAKES,
            'rounds': ROUNDS,
            'mode_order': 'shuffled every round',
            'rfc8937': 'signature cached as RFC 8937 Section 3 allows',
            'qsh': 'ratchet runs on every draw',
            'c2': 'one ratchet step per handshake, not per draw',
            'excluded': 'ML-KEM, X25519 and writing the state to disk',
        },
        'us_per_handshake': med,
        'diff_vs_rfc8937_cached': {k: paired(k, BASE) for k in MODES if k != BASE},
        'steal_pct_before': round(st0, 4),
        'steal_pct_after': round(st1, 4),
    }
    os.makedirs(os.path.join(HERE, 'results'), exist_ok=True)
    p = os.path.join(HERE, 'results', 'bench_v3.json')
    json.dump(res, open(p, 'w'), indent=1, ensure_ascii=False)
    print(json.dumps(res['us_per_handshake'], indent=1))
    print()
    for k, v in res['diff_vs_rfc8937_cached'].items():
        print('%-16s %+7.2f us  ci95 %s  positive %d/%d' % (
            k, v['median'], v['ci95'], v['rounds_positive'], v['of']))
    print('\nsteal', res['steal_pct_before'], '->', res['steal_pct_after'])
    print('written:', p)


if __name__ == '__main__':
    main()

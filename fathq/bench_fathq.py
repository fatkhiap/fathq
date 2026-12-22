"""Paired hedging cost per handshake (three 64-octet draws): HKDF and XOF modes."""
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
import qsh as qshmod      # noqa: E402
import srh                # noqa: E402
import fathq              # noqa: E402

DRAWS, N = 3, 64
ROUNDS, HANDSHAKES = 61, 200
BASE = 'rfc8937_xof_merged'

MODES = [
    'rfc8937_hkdf_per_draw',     # RFC 8937 as written: HKDF on every draw
    'rfc8937_hkdf_per_session',  # RFC 8937, HKDF once per session
    'static_hkdf',               # Sullivan draft style
    'qsh_hkdf',                  # QSH
    'c2_hkdf',                   # earlier candidate C2
    'rfc8937_xof_2stage',        # RFC 8937 with an XOF, two stages
    'rfc8937_xof_merged',        # RFC 8937 with an XOF, merged
    'fathq',                     # FATH-Q
]
XOF_MODES = {'rfc8937_xof_2stage', 'rfc8937_xof_merged', 'fathq'}


def steal():
    try:
        p = open('/proc/stat').readline().split()
        v = [int(x) for x in p[1:]]
        return 100.0 * v[7] / sum(v)
    except Exception:
        return float('nan')


def make(kind, signer, seed):
    if kind == 'rfc8937_hkdf_per_draw':
        return qshmod.HedgeRFC8937(signer, cache_sig=True)
    if kind == 'rfc8937_hkdf_per_session':
        return srh.HedgeRFC8937Session(signer, draws=DRAWS, n=N)
    if kind == 'static_hkdf':
        return qshmod.HedgeStatic(seed)
    if kind == 'qsh_hkdf':
        return qshmod.HedgeQSH(seed)
    if kind == 'c2_hkdf':
        return srh.HedgeC2Session(seed, draws=DRAWS, n=N)
    if kind == 'rfc8937_xof_2stage':
        return fathq.HedgeRFC8937XOF2(signer, draws=DRAWS, n=N)
    if kind == 'rfc8937_xof_merged':
        return fathq.HedgeRFC8937XOF1(signer, draws=DRAWS, n=N)
    if kind == 'fathq':
        return fathq.HedgeFATHQ(seed, draws=DRAWS, n=N)
    raise ValueError(kind)


def one_round(signer, seed, pbs_hkdf, pbs_xof, rng):
    out = {}
    order = list(MODES)
    random.shuffle(order)
    for kind in order:
        h = make(kind, signer, seed)
        pbs = pbs_xof if kind in XOF_MODES else pbs_hkdf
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
    signer = qshmod.ToySchnorr(bits=20, seed=b'fathq-bench')
    seed = bytes(range(32))
    rng = os.urandom
    pks = [os.urandom(1216) for _ in range(16)]
    nonces = [os.urandom(32) for _ in range(16)]
    pbs_hkdf = [srh.peer_bind(p, n) for p, n in zip(pks, nonces)]
    pbs_xof = [fathq.peer_bind(p, n) for p, n in zip(pks, nonces)]

    s0 = steal()
    one_round(signer, seed, pbs_hkdf, pbs_xof, rng)      # warm-up
    per = {k: [] for k in MODES}
    for _ in range(ROUNDS):
        r = one_round(signer, seed, pbs_hkdf, pbs_xof, rng)
        for k in MODES:
            per[k].append(r[k])
    s1 = steal()

    med = {k: round(statistics.median(v), 2) for k, v in per.items()}

    def paired(a, b):
        d = [x - y for x, y in zip(per[a], per[b])]
        rnd = random.Random(99)
        boots = sorted(statistics.median(rnd.choices(d, k=len(d)))
                       for _ in range(10000))
        pos = sum(1 for x in d if x > 0)
        neg = sum(1 for x in d if x < 0)
        n = pos + neg
        c = sum(math.comb(n, i) for i in range(min(pos, neg) + 1))
        p = min(1.0, 2.0 * c / (2.0 ** n)) if n else 1.0
        return {'median': round(statistics.median(d), 2),
                'ci95': [round(boots[249], 2), round(boots[9750], 2)],
                'positive': pos, 'negative': neg, 'of': len(d),
                'sign_test_p': round(p, 6)}

    res = {
        'note': 'microseconds per handshake, hedging only, three 64-octet draws',
        'protocol': {
            'draws_per_handshake': DRAWS, 'octets_per_draw': N,
            'handshakes_per_round': HANDSHAKES, 'rounds': ROUNDS,
            'mode_order': 'shuffled every round',
            'rfc8937': ('signature cached as RFC 8937 Section 3 allows; the XOF '
                        'versions use SHAKE256, which is fair because RFC 8937 '
                        'names HKDF only as an example'),
            'excluded': 'ML-KEM, X25519 and writing the state to disk',
        },
        'us_per_handshake': med,
        'diff_vs_rfc8937_xof_merged': {k: paired(k, BASE) for k in MODES if k != BASE},
        'steal_pct_before': round(s0, 4),
        'steal_pct_after': round(s1, 4),
    }
    os.makedirs(os.path.join(HERE, 'results'), exist_ok=True)
    p = os.path.join(HERE, 'results', 'bench_fathq.json')
    json.dump(res, open(p, 'w'), indent=1, ensure_ascii=False)
    for k in MODES:
        print('%-26s %8.2f us' % (k, med[k]))
    print('\nagainst %s:' % BASE)
    for k, v in res['diff_vs_rfc8937_xof_merged'].items():
        print('  %-24s %+8.2f  ci95 %s  positive %d/%d  p %.4g' % (
            k, v['median'], v['ci95'], v['positive'], v['of'], v['sign_test_p']))
    print('\nsteal', res['steal_pct_before'], '->', res['steal_pct_after'])
    print('written:', p)


if __name__ == '__main__':
    main()

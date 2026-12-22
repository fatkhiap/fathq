"""SP 800-22 on five streams (100 x 10^6 bits): proportion and uniformity, seeded by FATHQ_SEED."""
import json
import math
import os
import struct
import sys
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import numpy as np        # noqa: E402
import sts                # noqa: E402
import fathq              # noqa: E402

NSEQ, NBITS, ALPHA = 100, 10 ** 6, 0.01
NBYTES = NBITS // 8
SEED = int(os.environ.get('FATHQ_SEED', '20261221'))

# label used in each stream's seed derivation (frozen: changing it changes the data)
STREAMS = {
    'urandom': None,
    'fathq_healthy_rng': 'fathq_rng_sehat',
    'fathq_broken_rng': 'fathq_rng_rusak',
    'static_broken_rng': 'statis_rng_rusak',
    'broken_rng_raw': 'rng_rusak_mentah',
}


def _derive(label, kind, idx, n=32):
    return fathq._xof(b'test_randomness/' + label + struct.pack('>Q', SEED)
                      + STREAMS[kind].encode() + struct.pack('>I', idx), n)


def drbg(kind, idx):
    """Repeatable healthy RNG: SHAKE256 in counter mode."""
    st = {'i': 0}
    key = _derive(b'drbg', kind, idx)

    def rng(n):
        out = fathq._xof(key + struct.pack('>Q', st['i']), n)
        st['i'] += 1
        return out
    return rng


def weak_rng(seed):
    st = {'i': 0}

    def rng(n):
        out = fathq._xof(b'weak' + struct.pack('>II', seed, st['i']), n)
        st['i'] += 1
        return out
    return rng


def gen(kind, idx):
    if kind == 'urandom':
        return os.urandom(NBYTES)
    if kind == 'broken_rng_raw':
        r = weak_rng(idx % (1 << 16))
        return b''.join(r(64) for _ in range(NBYTES // 64 + 1))[:NBYTES]
    if kind == 'static_broken_rng':
        # fixed secret, no ratchet
        S = _derive(b'statis', kind, idx)
        rng = weak_rng(idx % (1 << 16))
        out = bytearray()
        i = 0
        while len(out) < NBYTES:
            pb = fathq._xof(struct.pack('>I', i), 32)
            out += fathq._xof(fathq._lp(fathq.DOM, b'sesi', S, rng(32), pb), 192)
            i += 1
        return bytes(out[:NBYTES])
    h = fathq.HedgeFATHQ(_derive(b'benih-hedge', kind, idx))
    rng = drbg(kind, idx) if kind == 'fathq_healthy_rng' else weak_rng(idx % (1 << 16))
    out = bytearray()
    i = 0
    while len(out) < NBYTES:
        pb = fathq._xof(struct.pack('>I', i), 32)
        h.begin_session(rng, pb)
        for _ in range(3):
            out += h.coins(rng, pb, 64)
        i += 1
    return bytes(out[:NBYTES])


def one(job):
    kind, idx = job
    bits = np.unpackbits(np.frombuffer(gen(kind, idx), dtype=np.uint8))
    return sts.run_all(bits)


def bounds(m, alpha=ALPHA):
    ph = 1 - alpha
    d = 3 * math.sqrt(ph * (1 - ph) / m)
    return ph - d, ph + d


def igamc(a, x):
    if x < a + 1:
        s, t, n = 1.0 / a, 1.0 / a, 0
        while n < 1000:
            n += 1
            t *= x / (a + n)
            s += t
            if abs(t) < abs(s) * 1e-15:
                break
        return 1.0 - s * math.exp(-x + a * math.log(x) - math.lgamma(a))
    b0, c, d, hh = x + 1 - a, 1e300, 1.0 / (x + 1 - a), 1.0 / (x + 1 - a)
    for i in range(1, 1000):
        an = -i * (i - a)
        b0 += 2
        d = an * d + b0
        if abs(d) < 1e-30:
            d = 1e-30
        c = b0 + an / c
        if abs(c) < 1e-30:
            c = 1e-30
        d = 1.0 / d
        de = d * c
        hh *= de
        if abs(de - 1.0) < 1e-15:
            break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * hh


def uniformity(pvals):
    """P-value_T = igamc(9/2, chi^2/2) over 10 equal bins."""
    bins = [0] * 10
    for p in pvals:
        bins[min(9, int(p * 10))] += 1
    e = len(pvals) / 10.0
    chi = sum((b - e) ** 2 / e for b in bins)
    try:
        return igamc(4.5, chi / 2.0)
    except Exception:
        return float('nan')


def main():
    lo, hi = bounds(NSEQ)
    R = {'sequences': NSEQ, 'bits_per_sequence': NBITS, 'alpha': ALPHA, 'seed': SEED,
         'proportion_interval': [round(lo, 4), round(hi, 4)], 'streams': {}}
    with Pool(min(8, os.cpu_count() or 2)) as pool:
        for kind in STREAMS:
            t0 = time.time()
            rows = pool.map(one, [(kind, i) for i in range(NSEQ)])
            out = {}
            for nm in rows[0]:
                pv = [r[nm] for r in rows]
                npass = sum(1 for p in pv if p >= ALPHA)
                ut = uniformity(pv)
                out[nm] = {'passed': '%d/%d' % (npass, NSEQ),
                           'proportion': round(npass / NSEQ, 3),
                           'proportion_in_interval': lo <= npass / NSEQ <= hi,
                           'P_value_T': round(ut, 6),
                           'uniformity_ok': ut >= 0.0001}
            R['streams'][kind] = out
            n_ok = sum(1 for v in out.values()
                       if v['proportion_in_interval'] and v['uniformity_ok'])
            print('%-18s %2d/%d tests pass both checks  (%.0f s)' % (
                kind, n_ok, len(out), time.time() - t0), flush=True)
    p = os.path.join(HERE, 'results', 'randomness_fathq.json')
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(R, open(p, 'w'), indent=1, ensure_ascii=False)
    print('written:', p)


if __name__ == '__main__':
    main()

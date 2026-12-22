"""Rejection rate of each sts.py statistic on 1,000 random sequences.

Usage: python3 calibrate_sts.py [n_sequences]
"""
import hashlib
import json
import math
import os
import struct
import sys
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)                 # the test_randomness.py in this folder
import numpy as np        # noqa: E402
import sts                # noqa: E402
import test_randomness as T   # noqa: E402

SEED = b'kalibrasi-sts-v1'               # frozen label, keeps the sequences identical
NBYTES = T.NBITS // 8


def sequence(idx):
    return hashlib.shake_256(SEED + struct.pack('>I', idx)).digest(NBYTES)


def one(idx):
    b = np.unpackbits(np.frombuffer(sequence(idx), dtype=np.uint8))
    return sts.run_all(b)


def wilson(k, n, z=1.959964):
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def binom_pmf(k, n, p):
    return math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
                    + k * math.log(p) + (n - k) * math.log(1 - p))


def binom_two_sided(k, n, p):
    """Exact two-sided binomial p-value."""
    pk = binom_pmf(k, n, p)
    return min(1.0, sum(binom_pmf(i, n, p) for i in range(n + 1)
                        if binom_pmf(i, n, p) <= pk * (1 + 1e-9)))


def p_thin(m, rate):
    """P(pass count < p_hat - 3 sigma) for a given reject rate."""
    lo, _ = T.bounds(m)
    k_min = math.ceil(lo * m - 1e-12)
    return sum(binom_pmf(i, m, 1 - rate) for i in range(0, k_min))


def main():
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 1000
    t0 = time.time()
    with Pool(min(8, os.cpu_count() or 2)) as pool:
        rows = pool.map(one, range(n), chunksize=4)
    json.dump(rows, open(os.path.join(HERE, 'results', 'calibrate_sts_pvalues.json'), 'w'))
    stats = {}
    print('%-24s %-9s %-17s %-10s %-10s %-10s %s' % (
        'statistic', 'rejected', 'Wilson 95%', 'p binom', 'P-val_T', 'P(thin|100)', 'P(thin|300)'))
    for nm in rows[0]:
        pv = [r[nm] for r in rows]
        k = sum(1 for p in pv if p < T.ALPHA)
        lo, hi = wilson(k, n)
        pb = binom_two_sided(k, n, T.ALPHA)
        ut = T.uniformity(pv)
        rate = k / n
        g100 = p_thin(100, max(rate, 1e-9))
        g300 = p_thin(300, max(rate, 1e-9))
        stats[nm] = {'rejected': k, 'of': n, 'rate': round(rate, 4),
                     'wilson95': [round(lo, 4), round(hi, 4)],
                     'p_binomial_vs_1pct': round(pb, 4),
                     'P_value_T': round(ut, 6), 'uniformity_ok': ut >= 0.0001,
                     'p_thin_proportion_100': round(g100, 4),
                     'p_thin_proportion_300': round(g300, 4)}
        print('%-24s %4d/%d  [%.4f, %.4f]  %-10.4f %-10.6f %-12.4f %.4f' % (
            nm, k, n, lo, hi, pb, ut, g100, g300))
    ideal100 = p_thin(100, T.ALPHA)
    ideal300 = p_thin(300, T.ALPHA)
    exp100 = sum(v['p_thin_proportion_100'] for v in stats.values())
    print('\nchance an ideal statistic (1%% rate) comes out thin: %.4f at 100 sequences, %.4f at 300'
          % (ideal100, ideal300))
    print('expected thin statistics per random stream, 12 statistics, 100 sequences: %.2f' % exp100)
    R = {'generator': 'SHAKE256(seed || idx_32bit), seed %r' % SEED.decode(),
         'sequences': n, 'bits_per_sequence': T.NBITS, 'alpha': T.ALPHA,
         'statistics': stats,
         'p_thin_ideal': {'100': round(ideal100, 4), '300': round(ideal300, 4)},
         'expected_thin_per_stream_100': round(exp100, 3),
         'seconds': round(time.time() - t0)}
    p = os.path.join(HERE, 'results', 'calibrate_sts.json')
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump(R, open(p, 'w'), indent=1, ensure_ascii=False)
    print('written: %s (%d s)' % (p, R['seconds']))


if __name__ == '__main__':
    main()

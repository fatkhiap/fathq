"""Recheck a stream with 300 sequences (SP 800-22 Rev 1a, Section 4.2.2).

Usage: python3 recheck_marginal.py [stream]
"""
import json
import multiprocessing as mp
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import numpy as np        # noqa: E402
import sts                # noqa: E402
import test_randomness as T   # noqa: E402

NSEQ = 300
OFFSET = 10_000


def one(job):
    # pass the stream with the job; forkserver workers don't see globals set in main()
    stream, idx = job
    bits = np.unpackbits(np.frombuffer(T.gen(stream, OFFSET + idx), dtype=np.uint8))
    return sts.run_all(bits)


def main():
    stream = sys.argv[1] if len(sys.argv) > 1 else 'fathq_healthy_rng'
    lo, hi = T.bounds(NSEQ)
    with mp.Pool(min(8, os.cpu_count() or 2)) as pool:
        res = pool.map(one, [(stream, i) for i in range(NSEQ)])
    out = {}
    for nm in res[0]:
        pv = [r[nm] for r in res]
        npass = sum(1 for p in pv if p >= T.ALPHA)
        prop = npass / NSEQ
        pt = T.uniformity(pv)
        out[nm] = {'passed': f'{npass}/{NSEQ}', 'proportion': round(prop, 4),
                   'proportion_in_interval': lo <= prop <= hi,
                   'P_value_T': round(pt, 6), 'uniformity_ok': pt >= 0.0001}
    R = {'stream': stream, 'sequences': NSEQ, 'bits_per_sequence': T.NBITS, 'seed': T.SEED,
         'alpha': T.ALPHA, 'proportion_interval': [round(lo, 4), round(hi, 4)],
         'seed_offset': OFFSET, 'tests': out}
    p = os.path.join(HERE, 'results', 'randomness_fathq_recheck_%s.json' % stream)
    json.dump(R, open(p, 'w'), indent=1, ensure_ascii=False)
    failed = [n for n, v in out.items()
              if not (v['proportion_in_interval'] and v['uniformity_ok'])]
    print('proportion interval', R['proportion_interval'])
    for nm in sorted(out):
        v = out[nm]
        if not (v['proportion_in_interval'] and v['uniformity_ok']) or v['proportion'] < 0.97:
            print(' ', nm, v)
    print('failed:', failed if failed else 'none')
    print('written:', p)


if __name__ == '__main__':
    main()

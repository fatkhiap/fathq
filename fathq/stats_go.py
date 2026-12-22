"""Paired statistics (bootstrap CI, sign test) for results/bench_go.json."""
import json
import math
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = 'rfc8937_xof_merged'
RESAMPLES = 10_000
SEED = 20261220


def median(v):
    s = sorted(v)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2


def boot_ci(d, rng):
    n = len(d)
    meds = sorted(median([d[rng.randrange(n)] for _ in range(n)])
                  for _ in range(RESAMPLES))
    return meds[int(0.025 * RESAMPLES)], meds[int(0.975 * RESAMPLES)]


def sign_p(pos, n):
    """Two-sided sign test."""
    if n == 0:
        return 1.0
    k = min(pos, n - pos)
    s = sum(math.comb(n, i) for i in range(k + 1))
    return min(1.0, 2.0 * s / 2 ** n)


def main():
    d = json.load(open(os.path.join(HERE, 'results', 'bench_go.json')))
    per = {r['name']: r['rounds_us'] for r in d['rows']}
    rng = random.Random(SEED)
    out = {'note': 'paired differences against ' + BASE
                   + '; bootstrap %d resamples, seed %d' % (RESAMPLES, SEED),
           'rounds': d['rounds'],
           'handshakes_per_round': d['handshakes_per_round'],
           'base': BASE, 'modes': []}
    for r in d['rows']:
        m = r['name']
        e = {'name': m, 'median_us': round(median(per[m]), 3),
             'min_us': round(min(per[m]), 3)}
        if m != BASE:
            diff = [a - b for a, b in zip(per[m], per[BASE])]
            lo, hi = boot_ci(diff, rng)
            pos = sum(1 for x in diff if x > 0)
            e.update({'median_diff_us': round(median(diff), 4),
                      'ci95': [round(lo, 4), round(hi, 4)],
                      'positive': pos, 'of': len(diff),
                      'sign_test_p': sign_p(pos, len(diff))})
        out['modes'].append(e)
    p = os.path.join(HERE, 'results', 'bench_go_stats.json')
    json.dump(out, open(p, 'w'), indent=1, ensure_ascii=False)
    for e in out['modes']:
        if 'median_diff_us' in e:
            print('%-24s median %7.3f  diff %+8.4f  ci95 %s  positive %d/%d'
                  % (e['name'], e['median_us'], e['median_diff_us'],
                     e['ci95'], e['positive'], e['of']))
        else:
            print('%-24s median %7.3f  (base)' % (e['name'], e['median_us']))
    print('written:', p)


if __name__ == '__main__':
    main()

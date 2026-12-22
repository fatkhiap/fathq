"""Cost of one SHAKE256 call by output length (steps at multiples of the 136-octet rate)."""
import hashlib
import json
import os
import statistics
import time

N_ITER = 20000
ROUNDS = 21
LENGTHS = [32, 136, 137, 192, 224, 272, 273, 408]


def measure(n, data):
    t0 = time.perf_counter()
    for _ in range(N_ITER):
        hashlib.shake_256(data).digest(n)
    return (time.perf_counter() - t0) / N_ITER * 1e6


def main():
    data = os.urandom(100)
    for n in LENGTHS:          # warm-up
        measure(n, data)
    runs = {n: [] for n in LENGTHS}
    for _ in range(ROUNDS):
        for n in LENGTHS:
            runs[n].append(measure(n, data))
    med = {n: round(statistics.median(v), 4) for n, v in runs.items()}
    print('100-octet input, one absorb block\n')
    print('%8s %8s %10s' % ('output', 'blocks', 'us'))
    for n in LENGTHS:
        print('%8d %8d %10.4f' % (n, -(-n // 136), med[n]))
    d_192_224 = med[224] - med[192]
    d_272_273 = med[273] - med[272]
    print('\n192 -> 224 octets (still 2 blocks) : %+.4f us' % d_192_224)
    print('272 -> 273 octets (2 -> 3 blocks)  : %+.4f us' % d_272_273)
    out = {'note': 'microseconds per shake_256 call, 100-octet input',
           'iterations_per_measurement': N_ITER, 'rounds': ROUNDS,
           'us_per_call': {str(k): v for k, v in med.items()},
           'increase_192_to_224': round(d_192_224, 4),
           'increase_272_to_273': round(d_272_273, 4)}
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     'results', 'bench_block.json')
    json.dump(out, open(p, 'w'), indent=1, ensure_ascii=False)
    print('written:', p)


if __name__ == '__main__':
    main()

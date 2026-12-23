"""Active attacks on FATH-Q, each with a control.

Usage: python3 attack_fathq.py [--seed N] [--repeat RUNS]
"""
import argparse
import hashlib
import json
import math
import os
import random
import struct
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, HERE)
import fathq                                  # noqa: E402

ALPHA = 0.001
Z_CRIT = 3.2905            # two-sided, alpha 0.001
T_CRIT = 4.5               # dudect
PB = b''                   # client_random, absorbed raw; set from the seed in main()
broken = lambda n: b'\x00' * n              # noqa: E731
results = []


def derive(seed, label, n=32):
    return hashlib.shake_256(b'attack_fathq/' + label.encode() + struct.pack('>Q', seed)).digest(n)


def poisson_threshold(lam, alpha=ALPHA):
    """Smallest k with P(X >= k) <= alpha for X ~ Poisson(lam)."""
    k, cdf = 0, 0.0
    while True:
        if 1.0 - cdf <= alpha:
            return k
        cdf += math.exp(-lam + k * math.log(lam) - math.lgamma(k + 1)) if lam > 0 else (1.0 if k == 0 else 0.0)
        k += 1


def report(name, broke, note='', **data):
    results.append(dict(name=name, broken=bool(broke), note=note, **data))
    print('%-56s %-9s %s' % (name, 'BROKEN' if broke else 'holds', note))


def _fork_pair(h, pb):
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        h.begin_session(broken, pb)
        os.write(w, h.coins(broken, pb, 64))
        os.close(w)
        os._exit(0)
    os.close(w)
    child = b''
    while len(child) < 64:
        p = os.read(r, 64 - len(child))
        if not p:
            break
        child += p
    os.close(r)
    os.waitpid(pid, 0)
    h.begin_session(broken, pb)
    return child, h.coins(broken, pb, 64)


# 1. fork
def attack_fork():
    child, parent = _fork_pair(fathq.HedgeFATHQ(b'benih-fork', fork_safe=False), PB)
    report('Fork: parent and child emit the same coins', child == parent,
           '(broken RNG, same peer: worst case)')


def attack_fork_rfc8937():
    import qsh as qshmod
    signer = qshmod.ToySchnorr(bits=16, seed=b'fork-rfc')
    child, parent = _fork_pair(fathq.HedgeRFC8937XOF1(signer), b'')
    report('Fork on RFC 8937: parent and child are equal', child == parent,
           '(hedge key and counter are copied too)')


def attack_fork_mitigated():
    child, parent = _fork_pair(fathq.HedgeFATHQ(b'benih-fork'), PB)
    report('Fork with FATH-Q re-keying: still equal', child == parent,
           '(the mitigation works if this row holds)')


# 2. thread races
def _run_threads(work, n=8):
    ts = [threading.Thread(target=work) for _ in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()


def attack_threads():
    h = fathq.HedgeFATHQ(b'benih-thread')
    out, lock = [], threading.Lock()

    def work():
        for _ in range(200):
            h.begin_session(broken, PB)
            c = h.coins(broken, PB, 64)
            with lock:
                out.append(c)

    _run_threads(work)
    rep = len(out) - len(set(out))
    report('Thread race: some coins are issued twice', rep > 0,
           '(%d of %d draws repeat)' % (rep, len(out)))


def attack_threads_forced():
    """Force the race open with a sleep between reading and writing S (the GIL hides it)."""
    h = fathq.HedgeFATHQ(b'benih-paksa')
    out, lock = [], threading.Lock()

    def work():
        for _ in range(10):
            S = h.S
            c, nxt = fathq.fathq_session(S, broken(32), PB, h._ncoins)
            time.sleep(0.0005)               # race window
            h.S = nxt
            with lock:
                out.append(c[:64])

    _run_threads(work)
    rep = len(out) - len(set(out))
    report('Thread race, forced schedule', rep > 0,
           '(%d of %d draws repeat)' % (rep, len(out)))


def attack_threads_forced_locked():
    """Same forced window inside the lock."""
    h = fathq.HedgeFATHQ(b'benih-paksa-kunci')
    out, lock, step_lock = [], threading.Lock(), threading.Lock()

    def work():
        for _ in range(10):
            with step_lock:
                S = h.S
                c, nxt = fathq.fathq_session(S, broken(32), PB, h._ncoins)
                time.sleep(0.0005)
                h.S = nxt
            with lock:
                out.append(c[:64])

    _run_threads(work)
    rep = len(out) - len(set(out))
    report('Forced race with a lock: still repeats', rep > 0,
           '(%d of %d draws repeat)' % (rep, len(out)), repeats=rep, of=len(out))


# 3. partial state leakage
def attack_partial_leak(seed=0, N=4000):
    """Look for any 4-octet piece of the old state in the next 192 octets of coins."""
    h = fathq.HedgeFATHQ(b'benih-bocor' + struct.pack('>Q', seed))
    rng = random.Random(seed)
    rng_os = lambda n: rng.randbytes(n)          # noqa: E731  healthy, seeded RNG
    hits = 0
    for _ in range(N):
        S_old = h.S
        h.begin_session(rng_os, PB)
        c = h.coins(rng_os, PB, 192)
        if any(S_old[off:off + 4] in c for off in range(0, fathq.STATE, 4)):
            hits += 1
    lam = N * (fathq.STATE // 4) * 189 / 2 ** 32
    k = poisson_threshold(lam)
    report('Pieces of the old state appear in the coins', hits >= k,
           '(%d of %d sessions; random expectation %.4f, threshold >= %d)' % (hits, N, lam, k),
           value=hits, expected=lam, threshold=k)
    return hits >= k


# 4. cross-session correlation
def attack_correlation(seed=0, sessions=200000):
    """Dead RNG and fixed peer: bit balance and repeated 4-octet blocks across sessions."""
    h = fathq.HedgeFATHQ(b'benih-korelasi' + struct.pack('>Q', seed))
    stream = bytearray()
    for _ in range(sessions):
        h.begin_session(broken, PB)
        stream += h.coins(broken, PB, 64)[:1]
    ones = sum(bin(b).count('1') for b in stream)
    total = len(stream) * 8
    z = (ones - total / 2) / math.sqrt(total / 4)
    blocks = [bytes(stream[i:i + 4]) for i in range(0, len(stream) - 3, 4)]
    rep = len(blocks) - len(set(blocks))
    lam = len(blocks) * (len(blocks) - 1) / 2 / 2 ** 32
    k = poisson_threshold(lam)
    b1, b2 = abs(z) > Z_CRIT, rep >= k
    report('Cross-session correlation: unbalanced bits', b1,
           '(ratio %.6f, z %+.2f, threshold |z| > %.4f)' % (ones / total, z, Z_CRIT),
           ratio=ones / total, z=z, threshold=Z_CRIT)
    report('Cross-session correlation: excess repeated 4-octet blocks', b2,
           '(%d repeats; birthday expectation %.2f, threshold >= %d)' % (rep, lam, k),
           value=rep, expected=lam, threshold=k)
    return b1, b2


# 5. timing side channel
def _welch_t(a, b):
    ma, mb = sum(a) / len(a), sum(b) / len(b)
    va = sum((x - ma) ** 2 for x in a) / (len(a) - 1)
    vb = sum((x - mb) ** 2 for x in b) / (len(b) - 1)
    return (ma - mb) / math.sqrt(va / len(a) + vb / len(b))


def _timing_test(fn, S_fixed, seed, n=60000):
    """dudect-style fixed-vs-random Welch t test; inputs prepared up front, top 5% dropped."""
    rng = random.Random(seed)
    cls = [rng.getrandbits(1) for _ in range(n)]
    inputs = [bytes(bytearray(S_fixed)) if c else rng.randbytes(len(S_fixed)) for c in cls]
    times = [0] * n
    for i in range(n):
        S = inputs[i]
        t0 = time.perf_counter_ns()
        fn(S)
        times[i] = time.perf_counter_ns() - t0
    cut = sorted(times)[int(0.95 * n)]
    a = [t for t, c in zip(times, cls) if c and t <= cut]
    b = [t for t, c in zip(times, cls) if not c and t <= cut]
    return _welch_t(a, b), sorted(a)[len(a) // 2], sorted(b)[len(b) // 2]


LEAK_FRACTION = 0.02       # size of the planted leak, as a share of one session


def _session_ns(fn, S, n=2000):
    """Median wall time of fn(S) in ns, measured before the test."""
    times = []
    for _ in range(n):
        t0 = time.perf_counter_ns()
        fn(S)
        times.append(time.perf_counter_ns() - t0)
    return sorted(times)[n // 2]


def attack_timing(seed=0):
    """Two fixed state classes against random states, plus a deliberately leaky control.

    The control busy-waits for LEAK_FRACTION of a median session when the first
    state octet is zero, so the leak scales with the machine: big enough to be
    found on a slow, noisy laptop, still small next to the session itself.
    """
    h = fathq.HedgeFATHQ(b'x')

    def session(S):
        h.S = S
        h.begin_session(broken, PB)

    leak_ns = max(100, int(LEAK_FRACTION * _session_ns(session, bytes(fathq.STATE))))

    def leaky_session(S):
        h.S = S
        h.begin_session(broken, PB)
        if S[0] == 0:                    # the planted leak
            end = time.perf_counter_ns() + leak_ns
            while time.perf_counter_ns() < end:
                pass

    w = fathq.STATE
    t_zero, m_zero, m_rand = _timing_test(session, b'\x00' * w, seed * 3 + 1)
    t_one, m_one, _ = _timing_test(session, b'\xff' * w, seed * 3 + 2)
    t_ctrl, m_c1, m_c2 = _timing_test(leaky_session, b'\x00' * w, seed * 3 + 3)
    tmax = max(abs(t_zero), abs(t_one))
    report('Timing depends on the state value', tmax > T_CRIT,
           '(|t| zero %.2f, one %.2f, threshold %.1f; median %d/%d/%d ns)'
           % (abs(t_zero), abs(t_one), T_CRIT, m_zero, m_one, m_rand),
           t_zero=t_zero, t_one=t_one, threshold=T_CRIT)
    report('Control: timing test misses a deliberately leaky variant', not abs(t_ctrl) > T_CRIT,
           '(|t| %.2f, planted leak %d ns, median gap %d ns; must hold for the timing test to mean anything)'
           % (abs(t_ctrl), leak_ns, m_c1 - m_c2), t=t_ctrl, leak_ns=leak_ns, control=True)
    return tmax > T_CRIT, abs(t_ctrl) > T_CRIT


# 6. encoding ambiguity
def attack_encoding():
    from kmac import bytepad, encode_string
    h = fathq.HedgeFATHQ(b'benih-kode')

    def encode(S, ros, pb):
        # everything absorbed after the customization block
        return bytepad(encode_string(S), 136) + fathq._lp(b'sesi', ros, pb)

    w = fathq.STATE
    a = encode(b'A' * w, b'B' * 32, b'C' * 32)
    b = encode(b'A' * (w - 1) + b'B', b'B' * 31 + b'C', b'C' * 32)
    report('Ambiguous encoding: two different inputs encode the same', a == b)
    fixed = len(h.S) == w and all(len(x) == 32 for x in (broken(32), PB))
    report('Every field has a fixed length', not fixed,
           '(state %d octets, r_os and pb 32; if this holds, shifting a boundary is impossible)' % w)


# 7. output block independence
def attack_blocks(N=3000):
    """Check for containment or XOR between the coins and the next state."""
    h = fathq.HedgeFATHQ(b'benih-blok')
    hits = 0
    for _ in range(N):
        h.begin_session(os.urandom, PB)
        c, S = bytes(h._buf), h.S
        if any(S[o:o + 32] in c for o in range(0, len(S), 32)) \
                or (bytes(a ^ b for a, b in zip(S, c[:32])) in c) \
                or (bytes(a ^ b for a, b in zip(S, c[160:192])) == c[:32]):
            hits += 1
    report('Next state is simply related to the coins', hits > 0,
           '(%d of %d sessions)' % (hits, N))


def statistical_run(seed):
    global PB
    PB = derive(seed, 'pb')
    fired = {}
    fired['partial_leak'] = attack_partial_leak(seed)
    fired['bit_balance'], fired['repeated_4_octet_blocks'] = attack_correlation(seed)
    fired['timing'], fired['timing_control_detected'] = attack_timing(seed)
    return fired


def main():
    global PB
    ap = argparse.ArgumentParser()
    ap.add_argument('--seed', type=int, default=20261221)
    ap.add_argument('--repeat', type=int, default=0,
                    help='run the statistical detectors N times with different seeds')
    a = ap.parse_args()
    os.makedirs(os.path.join(HERE, 'results'), exist_ok=True)

    if a.repeat:
        counts, t0 = {}, time.time()
        for r in range(a.repeat):
            results.clear()
            print('--- run %d of %d' % (r + 1, a.repeat))
            for k, v in statistical_run(a.seed + r).items():
                counts[k] = counts.get(k, 0) + int(v)
        print('\nfired in %d runs (expected false alarms per detector %.2f):' % (a.repeat, a.repeat * ALPHA))
        for k, v in counts.items():
            print('  %-26s %d' % (k, v))
        p = os.path.join(HERE, 'results', 'attack_fathq_repeat.json')
        json.dump({'runs': a.repeat, 'first_seed': a.seed, 'alpha_per_detector': ALPHA,
                   'fired': counts, 'seconds': round(time.time() - t0)},
                  open(p, 'w'), indent=1)
        print('written:', p)
        return

    PB = derive(a.seed, 'pb')
    print('Active attacks on FATH-Q (seed %d)\n' % a.seed)
    attack_fork()
    attack_fork_rfc8937()
    attack_fork_mitigated()
    attack_threads()
    attack_threads_forced()
    attack_threads_forced_locked()
    attack_partial_leak(a.seed)
    attack_correlation(a.seed)
    attack_timing(a.seed)
    attack_encoding()
    attack_blocks()
    print()
    broke = [x['name'] for x in results if x['broken']]
    print('BROKEN:', broke if broke else 'none')
    p = os.path.join(HERE, 'results', 'attack_fathq.json')
    json.dump({'seed': a.seed, 'alpha_per_detector': ALPHA, 'results': results,
               'broken': broke}, open(p, 'w'), indent=1)
    print('written:', p)


if __name__ == '__main__':
    main()

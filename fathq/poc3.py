"""Experiments B to E with FATH-Q, same KEM and search harness as qsh/poc2.py.

Shor and the RNG failure are simulated (20-bit group, ENT-bit seed); the KEM,
KDFs and hedges are real. The attacker only sees public data.
"""
import hashlib
import json
import os
import struct
import sys
import time
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)
import hhk          # noqa: E402
import qsh          # noqa: E402
import fathq        # noqa: E402

NPROC = 4
ENT = 16


def weak_rng(seed):
    st = {'i': 0}

    def rng(n):
        out = qsh._expand(b'weak', struct.pack('>II', seed, st['i']), n)
        st['i'] += 1
        return out
    return rng


def weak_r_os(seed, L=32):
    return qsh._expand(b'weak', struct.pack('>II', seed, 0), L)


def coins_rfc8937(salt, seed, n=64):
    prk = qsh._extract(salt, weak_r_os(seed))
    return qsh._expand(prk, struct.pack('>Q', 0), n)


def coins_static(hedge_key, ctr, seed, n=64):
    return qsh._expand(hedge_key, qsh._lp(b'coins', struct.pack('>Q', ctr),
                                          weak_r_os(seed)), n)


def coins_fathq(S, pb, seed, n=64):
    data = (fathq._lp(fathq.DOM, b'sesi') + struct.pack('>I', 32) + S
            + struct.pack('>I', 32) + weak_r_os(seed)
            + struct.pack('>I', len(pb)) + pb)
    return fathq._xof(data, 3 * 64 + 32)[:n]


def _scan(job):
    lo, hi, mode, arg, ct_tail = job
    for s in range(lo, hi):
        if mode == 'rfc8937':
            c = coins_rfc8937(arg, s)
        elif mode == 'static':
            c = coins_static(arg[0], arg[1], s)
        else:
            c = coins_fathq(arg[0], arg[1], s)
        if hhk._x_pub(c[32:]) == ct_tail:
            return s
    return None


def search(mode, arg, ct, ent=ENT, budget=None, nproc=NPROC):
    space = budget if budget is not None else (1 << ent)
    ct_tail = ct[-32:]
    chunk = max(1024, space // (nproc * 16))
    jobs = [(lo, min(lo + chunk, space), mode, arg, ct_tail)
            for lo in range(0, space, chunk)]
    t = time.perf_counter()
    tried = 0
    with Pool(nproc) as pool:
        for job, res in zip(jobs, pool.imap(_scan, jobs)):
            tried += job[1] - job[0]
            if res is not None:
                pool.terminate()
                return res, tried, time.perf_counter() - t
    return None, tried, time.perf_counter() - t


def main():
    R = {'note': {
        'simulated': ["Shor's algorithm (brute-force dlog, group ~2^20)",
                      'RNG failure (%d-bit seed)' % ENT],
        'real': ['ML-KEM-768', 'X25519', 'KDF', 'RFC 8937 hedge',
                 'static hedge', 'FATH-Q'],
        'ent_bits': ENT}}
    t0 = time.perf_counter()
    pk, sk = hhk.keygen(os.urandom)
    nonce = os.urandom(32)
    pb = qsh.peer_bind(pk, nonce)
    dev = os.urandom(32)
    true_seed = 40_111 % (1 << ENT)

    # B. off-device attacker, broken RNG, static hedge and FATH-Q
    B = {}
    for nm, ctor, mode in (('static', lambda: qsh.HedgeStatic(dev), 'static'),
                           ('fathq', lambda: fathq.HedgeFATHQ(dev), 'fathq')):
        ct, ss = qsh.encaps(ctor(), pk, weak_rng(true_seed), nonce)
        if mode == 'static':
            arg = (qsh.HedgeStatic(os.urandom(32)).hedge_key, 0)
        else:
            arg = (fathq.HedgeFATHQ(os.urandom(32)).S, pb)
        f, tried, secs = search(mode, arg, ct)
        B[nm] = {'found': f is not None, 'guesses': tried,
                 'seconds': round(secs, 1)}
    h = fathq.HedgeFATHQ(dev)
    S_session = h.S
    ct, ss = qsh.encaps(h, pk, weak_rng(true_seed), nonce)
    f, tried, secs = search('fathq', (S_session, pb), ct)
    B['positive_control_fathq_S_known'] = {
        'found': f is not None, 'seed': f, 'guesses': tried,
        'seconds': round(secs, 1)}
    R['B'] = B

    # C. device seized later, past sessions
    C = {}
    h = qsh.HedgeStatic(dev)
    cts, sss = [], []
    for _ in range(3):
        c, s = qsh.encaps(h, pk, weak_rng(true_seed), nonce)
        cts.append(c)
        sss.append(s)
    opened = 0
    for idx, c in enumerate(cts):
        f, tried, secs = search('static', (qsh.HedgeStatic(dev).hedge_key, idx), c)
        if f is not None:
            opened += 1
    C['static_opened'] = '%d of 3' % opened

    h = fathq.HedgeFATHQ(dev)
    cts, states = [], []
    for _ in range(3):
        states.append(h.S)
        c, s = qsh.encaps(h, pk, weak_rng(true_seed), nonce)
        cts.append(c)
    S_final = h.S                      # the state the attacker seizes
    opened = 0
    total_guesses = 0
    for c in cts:
        f, tried, secs = search('fathq', (S_final, pb), c)
        total_guesses += tried
        if f is not None:
            opened += 1
    C['fathq_opened'] = '%d of 3' % opened
    C['fathq_guesses_per_session'] = total_guesses // 3
    f, tried, secs = search('fathq', (states[0], pb), cts[0])
    C['positive_control_fathq_S_i_known'] = {
        'found': f is not None, 'seed': f, 'guesses': tried,
        'seconds': round(secs, 1)}
    R['C'] = C

    # D. behaviour under rollback
    D = {}
    for nm, ctor in (('rfc8937',
                      lambda: qsh.HedgeRFC8937(qsh.ToySchnorr(bits=20,
                                                              seed=b'roll'))),
                     ('static', lambda: qsh.HedgeStatic(dev)),
                     ('fathq', lambda: fathq.HedgeFATHQ(dev))):
        hh = ctor()

        def save(h=hh):
            # restore everything that changes, counter included
            if hasattr(h, 'snapshot'):
                return ('snap', h.snapshot())
            return ('ctr', h.ctr)

        def restore(st, h=hh):
            if st[0] == 'snap':
                h.restore(st[1])
            else:
                h.ctr = st[1]
                if hasattr(h, '_buf'):
                    h._buf, h._off = b'', 0

        snap = save()
        c0 = hh.coins(weak_rng(true_seed), pb, 64)
        restore(snap)                       # exact replay: same peer, same nonce
        c1 = hh.coins(weak_rng(true_seed), pb, 64)
        restore(snap)                       # different peer
        pb2 = qsh.peer_bind(hhk.keygen(os.urandom)[0], nonce)
        c2 = hh.coins(weak_rng(true_seed), pb2, 64)
        restore(snap)                       # fresh nonce
        pb3 = qsh.peer_bind(pk, os.urandom(32))
        c3 = hh.coins(weak_rng(true_seed), pb3, 64)
        D[nm] = {'same_peer_same_nonce': c1 == c0,
                 'different_peer': c2 == c0,
                 'fresh_nonce': c3 == c0}
    R['D'] = D

    # E. a flow that mimics hybrid TLS 1.3
    E = {}
    signer = qsh.ToySchnorr(bits=20, seed=b'tls')
    for nm, ctor, mode in (
            ('rfc8937', lambda: qsh.HedgeRFC8937(signer), 'rfc8937'),
            ('fathq', lambda: fathq.HedgeFATHQ(dev), 'fathq')):
        hh = ctor()
        ct, ss = qsh.encaps(hh, pk, weak_rng(true_seed), nonce)
        secret = qsh._expand(qsh._extract(b'tls', ss), b'c hs traffic', 32)
        if mode == 'rfc8937':
            sk_rec = None
            cur = 1
            for x in range(1, signer.q):
                cur = cur * signer.g % signer.p
                if cur == signer.pk:
                    sk_rec = x
                    break
            s2 = qsh.ToySchnorr.__new__(qsh.ToySchnorr)
            s2.p, s2.q, s2.g, s2.sk = signer.p, signer.q, signer.g, sk_rec
            s2.pk = pow(s2.g, sk_rec, s2.p)
            arg = hashlib.sha3_256(s2.sign(b'QSH tag1')).digest()
        else:
            arg = (fathq.HedgeFATHQ(os.urandom(32)).S, pb)
        f, tried, secs = search(mode, arg, ct)
        key_recovered = False
        if f is not None:
            c = (coins_rfc8937(arg, f) if mode == 'rfc8937'
                 else coins_fathq(arg[0], arg[1], f))
            ct2, ss2 = hhk._encaps_from_coins(qsh.LABEL, pk, c[32:], c[:32], None)
            key_recovered = (qsh._expand(qsh._extract(b'tls', ss2),
                                         b'c hs traffic', 32) == secret)
        E[nm] = {'seed_found': f, 'guesses': tried, 'seconds': round(secs, 1),
                 'traffic_key_recovered': key_recovered}
    R['E'] = E

    R['total_seconds'] = round(time.perf_counter() - t0, 1)
    p = os.path.join(HERE, 'results', 'poc3.json')
    json.dump(R, open(p, 'w'), indent=1, ensure_ascii=False)
    print(json.dumps(R, indent=1, ensure_ascii=False))
    print('written:', p)


if __name__ == '__main__':
    main()

"""Known-answer vectors for FATH-Q, checked against fathq.py and (via testdata/) the Go hedge."""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fathq    # noqa: E402

DOM = b'FATHQ-v1'


def lp(*parts):
    return b''.join(struct.pack('>I', len(p)) + p for p in parts)


def shake(data, n):
    return hashlib.shake_256(data).digest(n)


def main():
    kat = {'dom': DOM.decode(), 'root': [], 'fork': [], 'session': [], 'chain': {}}
    failed = []

    for seed in (b'', bytes(range(32)), b'FATH-Q KAT seed'):
        s0 = shake(lp(DOM, b'root', seed), 32)
        kat['root'].append({'seed': seed.hex(), 'S0': s0.hex()})
        if fathq.HedgeFATHQ(seed, fork_safe=False).S != s0:
            failed.append('root %r' % seed)

    for S, pid in ((bytes(32), 1), (bytes(range(32)), 4242)):
        f = shake(lp(DOM, b'fork', S, struct.pack('>I', pid)), 32)
        kat['fork'].append({'S': S.hex(), 'id': pid, 'S_fork': f.hex()})

    cases = [(bytes(32), bytes(32), bytes(32)),
             (bytes(range(32)), bytes([0xA5]) * 32, bytes(range(32, 64))),
             (bytes(range(32)), bytes([0xA5]) * 32, b'')]   # empty pb: draw before the peer is known
    for S, ros, pb in cases:
        out = shake(lp(DOM, b'sesi', S, ros, pb), 224)
        kat['session'].append({'S': S.hex(), 'r_os': ros.hex(), 'pb': pb.hex(),
                               'coins': out[:192].hex(), 'S_next': out[192:].hex()})
        if len(pb) == 32:              # the Python class expects a 32-octet pb
            hh = fathq.HedgeFATHQ(b'', fork_safe=False)
            hh.S = S
            hh.begin_session(lambda n, r=ros: r[:n], pb)
            if bytes(hh._buf) != out[:192] or hh.S != out[192:]:
                failed.append('session S=%s' % S.hex()[:8])

    # a five-session chain with a dead RNG
    seed, pb = bytes(range(32)), bytes([1]) * 32
    S = shake(lp(DOM, b'root', seed), 32)
    hh = fathq.HedgeFATHQ(seed, fork_safe=False)
    trace = []
    for i in range(5):
        out = shake(lp(DOM, b'sesi', S, bytes(32), pb), 224)
        S = out[192:]
        hh.begin_session(lambda n: bytes(n), pb)
        if bytes(hh._buf) != out[:192]:
            failed.append('chain session %d' % i)
        trace.append(shake(out[:192], 32).hex())
    kat['chain'] = {'seed': seed.hex(), 'pb': pb.hex(), 'r_os': '32 zero octets every session',
                    'shake256_32_of_coins_per_session': trace, 'S_final': S.hex()}
    if hh.S != S:
        failed.append('chain final state')

    for p in (os.path.join(HERE, 'results', 'kat_fathq.json'),
              os.path.join(os.path.dirname(HERE), 'tls-impl-fathq', 'hedge', 'testdata',
                           'kat_fathq.json')):
        if os.path.isdir(os.path.dirname(os.path.dirname(p))):
            os.makedirs(os.path.dirname(p), exist_ok=True)
            json.dump(kat, open(p, 'w'), indent=1)
            print('written:', p)
    print('vectors:', len(kat['root']), 'root,', len(kat['fork']), 'fork,',
          len(kat['session']), 'session, one 5-session chain')
    print('Python HedgeFATHQ matches the formulas:', 'yes' if not failed else 'NO %s' % failed)
    return not failed


if __name__ == '__main__':
    sys.exit(0 if main() else 1)

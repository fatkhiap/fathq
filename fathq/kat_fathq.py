"""Known-answer vectors for FATH-Q, checked against fathq.py and (via testdata/) the Go hedge."""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fathq                            # noqa: E402
from kmac import kmac256, kmacxof256    # noqa: E402

DOM = b'FATHQ-v2'
STATE = 256

# NIST SP 800-185 KMAC256 samples 4 to 6 (KMAC_samples.pdf)
NIST_KEY = bytes(range(0x40, 0x60))
NIST = [
    (bytes(range(4)), b'My Tagged Application',
     '20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7'
     'f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd'),
    (bytes(range(200)), b'',
     '75358cf39e41494e949707927cee0af20a3ff553904c86b08f21cc414bcfd691'
     '589d27cf5e15369cbbff8b9a4c2eb17800855d0235ff635da82533ec6b759b69'),
    (bytes(range(200)), b'My Tagged Application',
     'b58618f71f92e1d56c1b8c55ddd7cd188b97b4ca4d99831eb2699a837da2e4d9'
     '70fbacfde50033aea585f1a2708510c32d07880801bd182898fe476876fc8965'),
]


def lp(*parts):
    return b''.join(struct.pack('>I', len(p)) + p for p in parts)


def shake(data, n):
    return hashlib.shake_256(data).digest(n)


def state(tag):
    return shake(b'kat state ' + tag, STATE)


def main():
    kat = {'dom': DOM.decode(), 'state_len': STATE, 'nist_kmac256': [],
           'root': [], 'fork': [], 'session': [], 'chain': {}}
    failed = []

    for x, custom, mac in NIST:
        got = kmac256(NIST_KEY, x, 64, custom)
        kat['nist_kmac256'].append({'key': NIST_KEY.hex(), 'x': x.hex(),
                                    'custom': custom.decode(), 'mac': mac})
        if got.hex() != mac:
            failed.append('NIST KMAC256 %r' % custom)

    for seed in (b'', bytes(range(32)), b'FATH-Q KAT seed'):
        s0 = shake(lp(DOM, b'root', seed), STATE)
        kat['root'].append({'seed': seed.hex(), 'S0': s0.hex()})
        if fathq.HedgeFATHQ(seed, fork_safe=False).S != s0:
            failed.append('root %r' % seed)

    for tag, pid in ((b'a', 1), (b'b', 4242)):
        S = state(tag)
        f = kmacxof256(S, lp(b'fork', struct.pack('>I', pid)), STATE, DOM)
        kat['fork'].append({'S': S.hex(), 'id': pid, 'S_fork': f.hex()})
        if fathq.fathq_fork(S, pid) != f:
            failed.append('fork %d' % pid)

    cases = [(state(b'c'), bytes(32), bytes(32)),
             (state(b'd'), bytes([0xA5]) * 32, bytes(range(32, 64))),
             (state(b'd'), bytes([0xA5]) * 32, b'')]   # empty pb: draw before the peer is known
    for S, ros, pb in cases:
        out = kmacxof256(S, lp(b'sesi', ros, pb), 192 + STATE, DOM)
        kat['session'].append({'S': S.hex(), 'r_os': ros.hex(), 'pb': pb.hex(),
                               'coins': out[:192].hex(), 'S_next': out[192:].hex()})
        hh = fathq.HedgeFATHQ(b'', fork_safe=False)
        hh.S = S
        hh.begin_session(lambda n, r=ros: r[:n], pb)
        if bytes(hh._buf) != out[:192] or hh.S != out[192:]:
            failed.append('session S=%s' % S.hex()[:8])

    # a five-session chain with a dead RNG
    seed, pb = bytes(range(32)), bytes([1]) * 32
    S = shake(lp(DOM, b'root', seed), STATE)
    hh = fathq.HedgeFATHQ(seed, fork_safe=False)
    trace = []
    for i in range(5):
        out = kmacxof256(S, lp(b'sesi', bytes(32), pb), 192 + STATE, DOM)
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
    print('vectors: 3 NIST KMAC256,', len(kat['root']), 'root,', len(kat['fork']), 'fork,',
          len(kat['session']), 'session, one 5-session chain')
    print('KMAC256 matches NIST, HedgeFATHQ matches the formulas:',
          'yes' if not failed else 'NO %s' % failed)
    return not failed


if __name__ == '__main__':
    sys.exit(0 if main() else 1)

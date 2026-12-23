"""Basic tests for FATH-Q."""
import os
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, HERE)
import qsh as qshmod      # noqa: E402
import fathq              # noqa: E402

PK = os.urandom(1216)
PB = fathq.peer_bind(PK, b'nonce-contoh')
broken = lambda n: b'\x00' * n          # noqa: E731
failed = []


def check(name, ok, note=''):
    print('%-62s %s %s' % (name, 'PASS' if ok else 'FAIL', note))
    if not ok:
        failed.append(name)


# 1. healthy RNG
h = fathq.HedgeFATHQ(b'benih')
c = []
for _ in range(2000):
    h.begin_session(os.urandom, PB)
    for _ in range(3):
        c.append(h.coins(os.urandom, PB, 64))
check('Healthy RNG: 6,000 draws are all distinct', len(set(c)) == len(c))

# 2. completely broken RNG
h = fathq.HedgeFATHQ(b'benih')
c = []
for _ in range(2000):
    h.begin_session(broken, PB)
    for _ in range(3):
        c.append(h.coins(broken, PB, 64))
check('Broken RNG: 6,000 draws are still all distinct', len(set(c)) == len(c))

# 3. the three draws of one session do not overlap
h = fathq.HedgeFATHQ(b'benih')
h.begin_session(broken, PB)
a, b, d = (h.coins(broken, PB, 64) for _ in range(3))
check('Three draws in one session are distinct', len({a, b, d}) == 3)

# 4. the next state is not part of the coins
S1 = h.snapshot()[0]
check('Next state does not appear in the 192 octets of coins', S1 not in a + b + d)

# 5. forward security: the current state does not reveal past coins
h = fathq.HedgeFATHQ(b'benih')
past = []
for _ in range(5):
    h.begin_session(broken, PB)
    past.append(h.coins(broken, PB, 64))
h.begin_session(broken, PB)
Sx = h.snapshot()[0]
guesses = set()
for _ in range(64):                 # the attacker runs the chain 64 steps forward
    out, Sx = fathq.fathq_session(Sx, broken(32), PB, 3 * 64)
    for j in range(3):
        guesses.add(out[j * 64:(j + 1) * 64])
check('Forward security: 0 of 5 past coins can be derived',
      not any(x in guesses for x in past))

# 6. positive control for test 5
h2 = fathq.HedgeFATHQ(b'benih')
S0 = h2.snapshot()[0]
out, _ = fathq.fathq_session(S0, broken(32), PB, 3 * 64)
check('Positive control: with that session state the first coins are found',
      out[:64] == past[0])

# 7. rollback repeats only if RNG and peer repeat too
h = fathq.HedgeFATHQ(b'benih')
h.begin_session(broken, PB)
saved = h.snapshot()
h.begin_session(broken, PB)
x = h.coins(broken, PB, 64)
h.restore(saved)
h.begin_session(broken, PB)
y = h.coins(broken, PB, 64)
check('Rollback with the same RNG output and peer repeats', x == y, '(as stated)')
h.restore(saved)
h.begin_session(broken, fathq.peer_bind(os.urandom(1216), b'lain'))
z = h.coins(broken, PB, 64)
check('Rollback with a different peer does not repeat', z != x)

# 8. negative control: the static hedge repeats after rollback
hs = qshmod.HedgeStatic(b'benih')
hs.coins(broken, b'', 64)
sv = hs.snapshot()
p = hs.coins(broken, b'', 64)
hs.restore(sv)
q = hs.coins(broken, b'', 64)
check('Negative control: static hedge repeats after rollback', p == q)

# 9. negative control: RFC 8937 falls once the signing key is recovered
signer = qshmod.ToySchnorr(bits=16, seed=b'uji-fathq')
hr = fathq.HedgeRFC8937XOF1(signer)
hr.begin_session(broken, b'')
real = hr.coins(broken, b'', 64)
sk = signer.recover_sk_by_shor()
sh = fathq._xof(signer.sign(b'QSH tag1', sk=sk), 32)
forged = fathq._xof(fathq._lp(sh) + struct.pack('>I', 32) + broken(32)
                    + struct.pack('>I', 8) + struct.pack('>Q', 0), 192)
check('Negative control: RFC 8937 recovered by the simulated quantum attacker',
      forged[:64] == real, '(sk recovered: %d)' % sk)

# 10. the state is longer than the rate, as the security argument needs
h = fathq.HedgeFATHQ(b'benih')
check('State is %d octets, longer than the 136-octet rate' % len(h.S),
      len(h.S) == fathq.STATE and fathq.STATE > fathq.RATE)

# 11. the next state is the KMACXOF256 output after the coins
h = fathq.HedgeFATHQ(b'benih')
S0 = h.S
h.begin_session(broken, PB)
from kmac import kmacxof256
ref = kmacxof256(S0, fathq._lp(b'sesi', broken(32), PB), 192 + fathq.STATE, b'FATHQ-v2')
check('Session output equals KMACXOF256(S, lp("sesi", r_os, pb))',
      bytes(h._buf) == ref[:192] and h.S == ref[192:])

# 12. cost of peer_bind when it has to be computed separately
t0 = time.perf_counter()
for _ in range(20000):
    fathq.peer_bind(PK, b'nonce')
us = (time.perf_counter() - t0) / 20000 * 1e6
print()
print('peer_bind over a 1216-octet key share: %.2f us per handshake.' % us)
print('In a real TLS stack this can be zero: the transcript hash over the')
print('ClientHello is already computed before the server draws its coins.')

print()
print('FAILED:', failed if failed else 'none')

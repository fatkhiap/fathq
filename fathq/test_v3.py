"""Basic tests for the C1, C2 and C3 candidates."""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), 'qsh'))
sys.path.insert(0, HERE)
import qsh as qshmod      # noqa: E402
import srh                # noqa: E402

PB = srh.peer_bind(b'pk-contoh', b'nonce-contoh')
broken = lambda n: b'\x00' * n          # noqa: E731
failed = []


def check(name, ok, note=''):
    print('%-58s %s %s' % (name, 'PASS' if ok else 'FAIL', note))
    if not ok:
        failed.append(name)


# 1. distinct coins per session, healthy RNG
h = srh.HedgeC2Session(b'benih', draws=3, n=64)
coins = []
for _ in range(2000):
    h.begin_session(os.urandom, PB)
    for _ in range(3):
        coins.append(h.coins(os.urandom, PB, 64))
check('C2: 6,000 draws are all distinct', len(set(coins)) == len(coins),
      '(%d draws)' % len(coins))

# 2. distinct coins even with a constant RNG
h = srh.HedgeC2Session(b'benih', draws=3, n=64)
coins = []
for _ in range(2000):
    h.begin_session(broken, PB)
    for _ in range(3):
        coins.append(h.coins(broken, PB, 64))
check('C2: broken RNG, 6,000 draws still distinct', len(set(coins)) == len(coins))

# 3. negative control: static hedge with a broken RNG and a rolled-back counter
hs = qshmod.HedgeStatic(b'benih')
hs.coins(broken, PB, 64)
saved = hs.snapshot()
a = hs.coins(broken, PB, 64)
hs.restore(saved)
b = hs.coins(broken, PB, 64)
check('Negative control: static hedge repeats coins after rollback', a == b)

# 4. C2 after rollback repeats only if RNG output and peer repeat
h = srh.HedgeC2Session(b'benih', draws=3, n=64)
h.begin_session(broken, PB)
saved = h.snapshot()
h.begin_session(broken, PB)
a = h.coins(broken, PB, 64)
h.restore(saved)
h.begin_session(broken, PB)
b = h.coins(broken, PB, 64)
check('C2: rollback with the same RNG output and peer repeats', a == b, '(as stated)')
h.restore(saved)
h.begin_session(broken, srh.peer_bind(b'pk-lain', b'nonce-lain'))
c = h.coins(broken, PB, 64)
check('C2: rollback with a different peer does not repeat', c != a)

# 5. C2 forward security: the current state does not reveal earlier coins
h = srh.HedgeC2Session(b'benih', draws=3, n=64)
past = []
for i in range(5):
    h.begin_session(broken, PB)
    past.append(h.coins(broken, PB, 64))
h.begin_session(broken, PB)
Hx = h.snapshot()[0]
guesses = set()
for _ in range(64):
    out = srh._expand(Hx, srh._lp(b'sesi', broken(32), PB), 3 * 64 + 32)
    for j in range(3):
        guesses.add(out[j * 64:(j + 1) * 64])
    Hx = out[-32:]
check('C2: 0 of 5 past coins derivable from the current state',
      not any(x in guesses for x in past))

# 6. positive control for test 5
h2 = srh.HedgeC2Session(b'benih', draws=3, n=64)
H0 = h2.snapshot()[0]
out = srh._expand(H0, srh._lp(b'sesi', broken(32), PB), 3 * 64 + 32)
check('Positive control: with that session state the first coins are found',
      out[:64] == past[0])

# 7. C3: after a crash no epoch is used twice
d = tempfile.mkdtemp()
try:
    path = os.path.join(d, 'state.bin')
    before = []
    h = srh.HedgeC3Checkpoint(b'benih', draws=3, n=64, k=8, store_path=path)
    for i in range(40):
        h.begin_session(broken, PB)
        before.append(h.coins(broken, PB, 64))
        if i == 23:                      # the process dies here
            break
    h2 = srh.HedgeC2Session(b'benih', draws=3, n=64)
    h2.restore((open(path, 'rb').read(), 0))
    after = []
    for _ in range(40):
        h2.begin_session(broken, PB)
        after.append(h2.coins(broken, PB, 64))
    check('C3: after a crash, 0 coins are reused',
          not (set(before) & set(after)), '(%d before, %d after)' % (len(before), len(after)))

    # 8. negative control: a plain checkpoint of the current state does repeat
    path2 = os.path.join(d, 'state2.bin')
    h3 = srh.HedgeC3Checkpoint(b'benih', draws=3, n=64, k=8, store_path=path2)
    h3._jump = lambda H: H              # plain checkpoint, no jump
    before2 = []
    for i in range(24):
        h3.begin_session(broken, PB)
        before2.append(h3.coins(broken, PB, 64))
    h4 = srh.HedgeC2Session(b'benih', draws=3, n=64)
    h4.restore((open(path2, 'rb').read(), 0))
    after2 = []
    for _ in range(24):
        h4.begin_session(broken, PB)
        after2.append(h4.coins(broken, PB, 64))
    reused = set(before2) & set(after2)
    check('Negative control: a plain checkpoint reuses an epoch', bool(reused),
          '(%d coins reused)' % len(reused))
finally:
    shutil.rmtree(d)

# 9. C1 is forward secure as well
h = srh.HedgeC1Fold(b'benih')
c1 = h.coins(broken, PB, 64)
H1 = h.snapshot()[0]
check('C1: the next state is not part of the coins', H1 not in (c1[:32], c1[32:]))

print()
print('FAILED:', failed if failed else 'none')

"""FATH-Q randomness hedge and the two SHAKE256 versions of RFC 8937 used as baselines."""
import hashlib
import os
import struct

DOM = b"FATHQ-v1"
RATE = 136          # SHAKE256 rate in octets


def _lp(*parts):
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)


def _xof(data, n):
    return hashlib.shake_256(data).digest(n)


def peer_bind(pk, nonce=b""):
    return _xof(_lp(DOM + b"/peer", pk, nonce), 32)


class HedgeFATHQ:
    """One ratchet step per session. Re-keys in a forked child; callers sharing an
    instance across threads need a lock.
    """
    name = "FATH-Q"
    forward_secure = True
    per_session = True

    def __init__(self, seed, L=32, draws=3, n=64, fork_safe=True):
        self.S = _xof(_lp(DOM, b"root", seed), 32)
        self.i, self.L = 0, L
        self.draws, self.n = draws, n
        self._buf, self._off = b"", 0
        self._need = draws * n + 32
        blocks = -(-self._need // RATE)
        self.output_blocks = blocks
        self.block_slack = blocks * RATE - self._need
        # fixed prefix of lp(DOM, "sesi", S, r_os, pb); "sesi" is part of the spec
        self._pfx = _lp(DOM, b"sesi") + struct.pack(">I", 32)
        self._len32 = struct.pack(">I", 32)
        self._pid = os.getpid()
        if fork_safe and hasattr(os, "register_at_fork"):
            os.register_at_fork(after_in_child=self._rekey_after_fork)

    def _rekey_after_fork(self):
        if self.S is None:
            return
        self._pid = os.getpid()
        self.S = _xof(_lp(DOM, b"fork", self.S,
                          struct.pack(">I", self._pid)), 32)
        self._buf, self._off = b"", 0

    def begin_session(self, rng, peer_bind=b""):
        if self.S is None:
            raise RuntimeError("state already erased")
        data = (self._pfx + self.S + self._len32 + rng(self.L)
                + self._len32 + peer_bind)
        if len(data) > RATE:
            raise RuntimeError("absorbed input exceeds one block: %d" % len(data))
        out = _xof(data, self._need)       # the sponge object is dropped here
        self.S = out[-32:]
        self._buf, self._off = out[:-32], 0
        self.i += 1

    def coins(self, rng, peer_bind=b"", n=64):
        if self._off + n > len(self._buf):
            self.begin_session(rng, peer_bind)
        out = self._buf[self._off:self._off + n]
        self._off += n
        return out

    def snapshot(self):
        return (self.S, self.i)

    def restore(self, s):
        self.S, self.i = s
        self._buf, self._off = b"", 0


class HedgeRFC8937XOF2:
    """RFC 8937 over SHAKE256 with Extract and Expand kept separate."""
    name = "RFC8937-XOF-2stage"
    forward_secure = False
    per_session = True

    def __init__(self, signer, tag1=b"QSH tag1", L=32, draws=3, n=64):
        self.signer, self.L, self.ctr = signer, L, 0
        self.draws, self.n = draws, n
        self._sig_hash = _xof(signer.sign(tag1), 32)
        self._buf, self._off = b"", 0
        self._pfx = _lp(self._sig_hash) + struct.pack(">I", 32)
        self._len8 = struct.pack(">I", 8)

    def begin_session(self, rng, peer_bind=b""):
        prk = _xof(_lp(self._sig_hash, rng(self.L)), 32)
        tag2 = struct.pack(">Q", self.ctr)
        self.ctr += 1
        self._buf = _xof(_lp(prk, tag2), self.draws * self.n)
        self._off = 0

    def coins(self, rng, peer_bind=b"", n=64):
        if self._off + n > len(self._buf):
            self.begin_session(rng, peer_bind)
        out = self._buf[self._off:self._off + n]
        self._off += n
        return out


class HedgeRFC8937XOF1(HedgeRFC8937XOF2):
    """RFC 8937 over SHAKE256 with Extract and Expand merged (cheapest reading)."""
    name = "RFC8937-XOF-merged"

    def begin_session(self, rng, peer_bind=b""):
        tag2 = struct.pack(">Q", self.ctr)
        self.ctr += 1
        self._buf = _xof(self._pfx + rng(self.L) + self._len8 + tag2,
                         self.draws * self.n)
        self._off = 0

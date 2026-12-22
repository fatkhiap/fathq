"""Earlier design candidates (C1, C2, C2L, C3) and a session-scoped RFC 8937, all over HKDF-SHA3-256."""
import hashlib
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))), 'qsh'))
from qsh import _expand, _extract, _lp          # noqa: E402

DOM = b"SRH-v1"


class HedgeC1Fold:
    """Ratchet folded into the coins Expand call."""
    name = "C1-fold"
    forward_secure = True
    per_session = False

    def __init__(self, seed, L=32):
        self.H = _expand(_extract(b"hedge", seed), DOM + b"/root", 32)
        self.i, self.L = 0, L

    def coins(self, rng, peer_bind=b"", n=64):
        if self.H is None:
            raise RuntimeError("state already erased")
        out = _expand(self.H, _lp(b"coins", rng(self.L), peer_bind), n + 32)
        self.H = out[n:]
        self.i += 1
        return out[:n]

    def snapshot(self):
        return (self.H, self.i)

    def restore(self, s):
        self.H, self.i = s


class HedgeC2Session:
    """One ratchet step per session instead of per draw."""
    name = "C2-session"
    forward_secure = True
    per_session = True

    def __init__(self, seed, L=32, draws=3, n=64, bind_peer=True):
        self.H = _expand(_extract(b"hedge", seed), DOM + b"/root", 32)
        self.i, self.L = 0, L
        self.draws, self.n, self.bind_peer = draws, n, bind_peer
        self._buf, self._off = b"", 0

    def begin_session(self, rng, peer_bind=b""):
        if self.H is None:
            raise RuntimeError("state already erased")
        pb = peer_bind if self.bind_peer else b""
        need = self.draws * self.n + 32
        out = _expand(self.H, _lp(b"sesi", rng(self.L), pb), need)
        self.H = out[-32:]
        self._buf, self._off = out[:-32], 0
        self.i += 1

    def coins(self, rng, peer_bind=b"", n=64):
        if self._off + n > len(self._buf):
            self.begin_session(rng, peer_bind)
        out = self._buf[self._off:self._off + n]
        self._off += n
        return out

    def snapshot(self):
        return (self.H, self.i)

    def restore(self, s):
        self.H, self.i = s
        self._buf, self._off = b"", 0


class HedgeC2Lite(HedgeC2Session):
    """C2 without the peer binding."""
    name = "C2-lite"

    def __init__(self, seed, L=32, draws=3, n=64):
        super().__init__(seed, L=L, draws=draws, n=n, bind_peer=False)


def peer_bind(pk, nonce=b""):
    return hashlib.sha3_256(_lp(DOM + b"/peer", pk, nonce)).digest()


class HedgeRFC8937Session:
    """RFC 8937 with one Extract/Expand per session, for a fair comparison with C2."""
    name = "RFC8937-session"
    forward_secure = False
    per_session = True

    def __init__(self, signer, tag1=b"QSH tag1", L=32, draws=3, n=64):
        self.signer, self.tag1, self.L, self.ctr = signer, tag1, L, 0
        self.draws, self.n = draws, n
        self._sig_hash = hashlib.sha3_256(signer.sign(tag1)).digest()
        self._buf, self._off = b"", 0

    def begin_session(self, rng, peer_bind=b""):
        prk = _extract(self._sig_hash, rng(self.L))
        tag2 = struct.pack(">Q", self.ctr)
        self.ctr += 1
        self._buf = _expand(prk, tag2, self.draws * self.n)
        self._off = 0

    def coins(self, rng, peer_bind=b"", n=64):
        if self._off + n > len(self._buf):
            self.begin_session(rng, peer_bind)
        out = self._buf[self._off:self._off + n]
        self._off += n
        return out


class HedgeC3Checkpoint(HedgeC2Session):
    """C2 with a reserved-jump checkpoint written once every k sessions."""
    name = "C3-checkpoint"

    def __init__(self, seed, L=32, draws=3, n=64, k=64, store_path=None):
        super().__init__(seed, L=L, draws=draws, n=n, bind_peer=True)
        self.k = k
        self.store_path = store_path
        self._until_checkpoint = 0
        self._pending_jump = None

    def _jump(self, H):
        return _expand(H, DOM + b"/jump", 32)

    def _write_durable(self, data):
        if self.store_path is None:
            return
        tmp = self.store_path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.store_path)
        d = os.open(os.path.dirname(os.path.abspath(self.store_path)), os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def begin_session(self, rng, peer_bind=b""):
        if self._until_checkpoint == 0:
            if self._pending_jump is not None:
                self.H = self._pending_jump   # the live chain moves to the branch
            j = self._jump(self.H)
            self._write_durable(j)
            self._pending_jump = j
            self._until_checkpoint = self.k
        self._until_checkpoint -= 1
        super().begin_session(rng, peer_bind)

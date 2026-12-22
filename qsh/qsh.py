"""QSH and the baseline hedges (RFC 8937, static symmetric) used in the experiments. Research code."""
import hashlib, hmac, struct, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import hhk

DOM = b"QSH-v1"

# KDF helpers (HKDF-SHA3-256)
def _extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha3_256).digest()

def _expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha3_256).digest()
        out += t; i += 1
    return out[:n]

def _lp(*parts):                      # length-prefixed encoding
    return b"".join(struct.pack(">I", len(p)) + p for p in parts)

# toy classical signature (stands in for Ed25519/ECDSA)
def _is_prime(n):
    if n < 2: return False
    for p in (2,3,5,7,11,13,17,19,23,29,31,37):
        if n % p == 0: return n == p
    d, r = n-1, 0
    while d % 2 == 0: d //= 2; r += 1
    for a in (2,3,5,7,11,13,17,19,23,29,31,37):
        x = pow(a, d, n)
        if x in (1, n-1): continue
        for _ in range(r-1):
            x = x*x % n
            if x == n-1: break
        else: return False
    return True

def _safe_prime(bits):
    q = (1 << bits) + 1
    while True:
        if _is_prime(q) and _is_prime(2*q+1): return q, 2*q+1
        q += 2

class ToySchnorr:
    """Deterministic Schnorr in a small group, so the key can be "recovered by Shor"."""
    def __init__(self, bits=20, seed=b"qsh-demo"):
        self.q, self.p = _safe_prime(bits)
        self.g = pow(2, (self.p-1)//self.q, self.p)
        assert pow(self.g, self.q, self.p) == 1 and self.g != 1
        self.sk = 1 + int.from_bytes(hashlib.sha3_256(seed).digest(), "big") % (self.q-1)
        self.pk = pow(self.g, self.sk, self.p)

    def _h(self, *parts):
        return int.from_bytes(hashlib.sha3_256(_lp(*parts)).digest(), "big") % self.q

    def sign(self, msg, sk=None):
        x = self.sk if sk is None else sk
        k = self._h(b"det", x.to_bytes(8, "big"), msg) or 1
        R = pow(self.g, k, self.p)
        Rb = R.to_bytes(8, "big")
        e = self._h(Rb, msg)
        s = (k + x*e) % self.q
        return Rb + s.to_bytes(8, "big")

    def verify(self, msg, sig):
        R = int.from_bytes(sig[:8], "big"); s = int.from_bytes(sig[8:], "big")
        e = self._h(sig[:8], msg)
        return pow(self.g, s, self.p) == (R * pow(self.pk, e, self.p)) % self.p

    def recover_sk_by_shor(self):
        """Stand-in for Shor: brute-force dlog."""
        cur = 1
        for x in range(1, self.q):
            cur = cur * self.g % self.p
            if cur == self.pk: return x
        raise RuntimeError("dlog not found")

# hedges
class HedgeRFC8937:
    """RFC 8937 Section 3: Expand(Extract(H(Sig(sk, tag1)), G(L)), tag2, n)."""
    name = "RFC8937"
    forward_secure = False
    def __init__(self, signer, tag1=b"QSH tag1", L=32, cache_sig=True):
        self.signer, self.tag1, self.L, self.ctr = signer, tag1, L, 0
        # RFC 8937 lets the signature be cached; cache_sig=False signs on every call
        self.cache_sig = cache_sig
        self._sig_hash = self._compute_sig_hash() if cache_sig else None
    def _compute_sig_hash(self):
        return hashlib.sha3_256(self.signer.sign(self.tag1)).digest()
    def coins(self, rng, peer_bind=b"", n=32):
        sh = self._sig_hash if self.cache_sig else self._compute_sig_hash()
        prk = _extract(sh, rng(self.L))
        tag2 = struct.pack(">Q", self.ctr); self.ctr += 1
        return _expand(prk, tag2, n)

class HedgeStatic:
    """Static symmetric hedge with a persistent counter (draft-sullivan-cfrg-raae, App. B)."""
    name = "static-symmetric"
    forward_secure = False
    def __init__(self, sk_sym, L=32):
        self.hedge_key = _expand(_extract(b"hedge", sk_sym), DOM + b"/static", 32)
        self.L, self.ctr = L, 0
    def coins(self, rng, peer_bind=b"", n=32):
        tag2 = struct.pack(">Q", self.ctr); self.ctr += 1
        return _expand(self.hedge_key, _lp(b"coins", tag2, rng(self.L)), n)
    def snapshot(self):
        return (self.hedge_key, self.ctr)
    def restore(self, s):
        self.hedge_key, self.ctr = s

class HedgeQSH:
    """Ratcheted hedge bound to the peer, no persistent counter."""
    name = "QSH"
    forward_secure = True
    def __init__(self, seed, L=32):
        self.H = _expand(_extract(b"hedge", seed), DOM + b"/root", 32)
        self.i, self.L = 0, L
    def coins(self, rng, peer_bind=b"", n=32):
        if self.H is None: raise RuntimeError("hedge state erased")
        out = _expand(self.H, _lp(b"coins", rng(self.L), peer_bind), n)
        self.H = _expand(self.H, DOM + b"/ratchet", 32)   # old H_i unrecoverable
        self.i += 1
        return out
    def snapshot(self):
        return (self.H, self.i)
    def restore(self, s):
        self.H, self.i = s

# KEM wrapper
LABEL = DOM

def keygen(rng):
    return hhk.keygen(rng)

def decaps(sk, ct):
    return hhk._decaps(LABEL, sk, ct)

def peer_bind(pk, nonce=b""):
    return hashlib.sha3_256(_lp(DOM + b"/peer", pk, nonce)).digest()

def encaps(hedge, pk, rng, nonce=b"", mlkem_encaps=None):
    """One hedged encapsulation; ML-KEM and X25519 coins come from the same hedge call."""
    ck = hedge.coins(rng, peer_bind(pk, nonce), 64)
    m, eph = ck[:32], ck[32:]
    return hhk._encaps_from_coins(LABEL, pk, eph, m, mlkem_encaps)

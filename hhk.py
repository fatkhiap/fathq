"""Hedged hybrid KEM (X25519 + ML-KEM-768): X-Wing-style baseline and two hedged variants. Research code."""
import hashlib, struct
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
from kyber_py.ml_kem import ML_KEM_768 as MLKEM

RAW = serialization.Encoding.Raw, serialization.PublicFormat.Raw
PK_M, CT_M = 1184, 1088

def _x_pub(sk32):
    return X25519PrivateKey.from_private_bytes(sk32).public_key().public_bytes(*RAW)

def _x_dh(sk32, pk32):
    return X25519PrivateKey.from_private_bytes(sk32).exchange(X25519PublicKey.from_public_bytes(pk32))

def _combine(label, ss_m, ss_x, ct_x, pk_x):
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + label).digest()

def _split_pk(pk):
    return pk[:PK_M], pk[PK_M:]

def _split_ct(ct):
    if len(ct) != CT_M + 32:
        raise ValueError("bad ciphertext length")
    return ct[:CT_M], ct[CT_M:]

# key generation / decapsulation (shared by all variants)
def keygen(rng):
    ek, dk = MLKEM._keygen_internal(rng(32), rng(32))
    skx = rng(32)
    pk = ek + _x_pub(skx)
    sk = dk + skx + pk                     # store pk for combiner
    return pk, sk

def _decaps(label, sk, ct):
    dk, skx, pk = sk[:2400], sk[2400:2432], sk[2432:]
    ct_m, ct_x = _split_ct(ct)
    ss_m = MLKEM.decaps(dk, ct_m)          # implicit rejection on tamper
    ss_x = _x_dh(skx, ct_x)
    return _combine(label, ss_m, ss_x, ct_x, pk[PK_M:])

# core deterministic encaps from coins
def _encaps_from_coins(label, pk, eph, m, mlkem_encaps=None):
    ek, pk_x = _split_pk(pk)
    enc = mlkem_encaps or MLKEM._encaps_internal
    ss_m, ct_m = enc(ek, m)
    ct_x = _x_pub(eph)
    ss_x = _x_dh(eph, pk_x)
    return ct_m + ct_x, _combine(label, ss_m, ss_x, ct_x, pk_x)

# Baseline (X-Wing-style)
LBL_XW = b"\\.//^\\"
def xwing_encaps(pk, rng):
    coins = rng(64)
    return _encaps_from_coins(LBL_XW, pk, coins[:32], coins[32:])
def xwing_decaps(sk, ct):
    return _decaps(LBL_XW, sk, ct)

# HHK v1 (hedged, stateless)
LBL_V1 = b"HHK-v1"
def _hedge_v1(hk, r_os, r_aux, pk):
    x = hashlib.shake_256()
    for part in (b"HHK-v1/coins", hk, r_os, r_aux, hashlib.sha3_256(pk).digest()):
        x.update(struct.pack(">I", len(part)) + part)   # length-prefixed, unambiguous
    return x.digest(64)

def hhk1_encaps(pk, hk, rng, aux_rng):
    c = _hedge_v1(hk, rng(32), aux_rng(32), pk)
    return _encaps_from_coins(LBL_V1, pk, c[:32], c[32:])
def hhk1_decaps(sk, ct):
    return _decaps(LBL_V1, sk, ct)

# HHK v2 (hedged + counter + health test + fault check)
LBL_V2 = b"HHK-v2"
class FaultDetected(Exception):
    pass

class HHK2Sender:
    """Sender state: hedge key and a monotonic counter (both persisted)."""
    def __init__(self, hk, ctr=0):
        self.hk, self.ctr, self.last_r = hk, ctr, None
        self.rng_alarms = 0

    def _coins(self, r_os, r_aux, pk):
        x = hashlib.shake_256()
        for part in (b"HHK-v2/coins", self.hk, struct.pack(">Q", self.ctr),
                     r_os, r_aux, hashlib.sha3_256(pk).digest()):
            x.update(struct.pack(">I", len(part)) + part)
        return x.digest(64)

    def encaps(self, pk, rng, aux_rng, mlkem_encaps=None, double_check=True):
        r_os, r_aux = rng(32), aux_rng(32)
        # repetition health test (SP 800-90B style); alarms only
        if r_os == self.last_r or len(set(r_os)) == 1:
            self.rng_alarms += 1
        self.last_r = r_os
        c = self._coins(r_os, r_aux, pk)
        self.ctr += 1                                     # never reuse a counter value
        ct, ss = _encaps_from_coins(LBL_V2, pk, c[:32], c[32:], mlkem_encaps)
        if double_check:                                  # detects transient faults
            ct2, ss2 = _encaps_from_coins(LBL_V2, pk, c[:32], c[32:], mlkem_encaps)
            if ct2 != ct or ss2 != ss:
                raise FaultDetected("encaps recomputation mismatch")
        return ct, ss

def hhk2_decaps(sk, ct):
    return _decaps(LBL_V2, sk, ct)

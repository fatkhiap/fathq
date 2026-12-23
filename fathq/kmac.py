"""KMAC256 and KMACXOF256 (NIST SP 800-185) on top of pycryptodome's cSHAKE256."""
from Crypto.Hash.cSHAKE128 import cSHAKE_XOF

RATE = 136          # cSHAKE256 rate in octets


def left_encode(x):
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return bytes([len(b)]) + b


def right_encode(x):
    b = x.to_bytes(max(1, (x.bit_length() + 7) // 8), "big")
    return b + bytes([len(b)])


def encode_string(s):
    return left_encode(8 * len(s)) + s


def bytepad(x, w):
    z = left_encode(w) + x
    return z + bytes(-len(z) % w)


def _kmac(key, x, n, custom, xof):
    tail = right_encode(0 if xof else 8 * n)
    data = bytepad(encode_string(key), RATE) + x + tail
    return cSHAKE_XOF(data, custom, 512, b"KMAC").read(n)


def kmac256(key, x, n, custom=b""):
    return _kmac(key, x, n, custom, False)


def kmacxof256(key, x, n, custom=b""):
    return _kmac(key, x, n, custom, True)

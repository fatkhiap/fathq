"""Twelve NIST SP 800-22 Rev 1a statistics in Python and numpy."""
import math
import numpy as np

# regularized upper incomplete gamma Q(a,x) (Numerical Recipes style)
def igamc(a, x):
    if x <= 0: return 1.0
    if x < a + 1:  # series for P, return 1-P
        ap, s, d = a, 1.0 / a, 1.0 / a
        for _ in range(10000):
            ap += 1; d *= x / ap; s += d
            if abs(d) < abs(s) * 1e-15: break
        return 1.0 - s * math.exp(-x + a * math.log(x) - math.lgamma(a))
    b = x + 1 - a; c = 1e300; d = 1 / b; h = d
    for i in range(1, 10000):
        an = -i * (i - a); b += 2
        d = an * d + b; d = 1e-300 if abs(d) < 1e-300 else d
        c = b + an / c; c = 1e-300 if abs(c) < 1e-300 else c
        d = 1 / d; de = d * c; h *= de
        if abs(de - 1) < 1e-15: break
    return math.exp(-x + a * math.log(x) - math.lgamma(a)) * h

def monobit(e):
    n = len(e); s = abs(int(2 * e.sum()) - n) / math.sqrt(n)
    return math.erfc(s / math.sqrt(2))

def block_frequency(e, M=128):
    n = len(e); N = n // M
    pi = e[:N * M].reshape(N, M).mean(axis=1)
    chi = 4 * M * ((pi - 0.5) ** 2).sum()
    return igamc(N / 2, chi / 2)

def runs(e):
    n = len(e); pi = e.mean()
    if abs(pi - 0.5) >= 2 / math.sqrt(n): return 0.0
    v = 1 + int((e[1:] != e[:-1]).sum())
    return math.erfc(abs(v - 2 * n * pi * (1 - pi)) / (2 * math.sqrt(2 * n) * pi * (1 - pi)))

def longest_run(e):
    n = len(e)
    if n < 6272: M, K, V, pis = 8, 3, [1, 2, 3, 4], [0.2148, 0.3672, 0.2305, 0.1875]
    elif n < 750000: M, K, V, pis = 128, 5, [4, 5, 6, 7, 8, 9], [0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124]
    else: M, K, V, pis = 10000, 6, [10, 11, 12, 13, 14, 15, 16], [0.0882, 0.2092, 0.2483, 0.1933, 0.1208, 0.0675, 0.0727]
    N = n // M; nu = [0] * (K + 1)
    for blk in e[:N * M].reshape(N, M):
        best = cur = 0
        for b in blk:
            cur = cur + 1 if b else 0; best = max(best, cur)
        idx = 0 if best <= V[0] else (K if best >= V[-1] else V.index(best))
        nu[idx] += 1
    chi = sum((nu[i] - N * pis[i]) ** 2 / (N * pis[i]) for i in range(K + 1))
    return igamc(K / 2, chi / 2)

def cusum(e, mode=0):
    x = 2 * e.astype(np.int64) - 1
    if mode: x = x[::-1]
    z = int(np.abs(np.cumsum(x)).max()); n = len(e)
    Phi = lambda t: 0.5 * math.erfc(-t / math.sqrt(2))
    # k bounds truncate toward zero as in NIST's cusum.c (matters for small n)
    s1 = sum(Phi((4 * k + 1) * z / math.sqrt(n)) - Phi((4 * k - 1) * z / math.sqrt(n))
             for k in range(int((-n / z + 1) / 4), int((n / z - 1) / 4) + 1))
    s2 = sum(Phi((4 * k + 3) * z / math.sqrt(n)) - Phi((4 * k + 1) * z / math.sqrt(n))
             for k in range(int((-n / z - 3) / 4), int((n / z - 1) / 4) + 1))
    return 1 - s1 + s2

def _phi(e, m):
    if m == 0: return 0.0
    n = len(e); ext = np.concatenate([e, e[:m - 1]]).astype(np.int64)
    idx = np.zeros(n, dtype=np.int64)
    for j in range(m): idx = (idx << 1) | ext[j:j + n]
    c = np.bincount(idx, minlength=1 << m) / n
    c = c[c > 0]
    return float((c * np.log(c)).sum())

def approx_entropy(e, m=10):
    n = len(e); ap = _phi(e, m) - _phi(e, m + 1)
    chi = 2 * n * (math.log(2) - ap)
    return igamc(2 ** (m - 1), chi / 2)

def _psi2(e, m):
    if m <= 0: return 0.0
    n = len(e); ext = np.concatenate([e, e[:m - 1]]).astype(np.int64)
    idx = np.zeros(n, dtype=np.int64)
    for j in range(m): idx = (idx << 1) | ext[j:j + n]
    c = np.bincount(idx, minlength=1 << m)
    return (2 ** m / n) * float((c.astype(np.float64) ** 2).sum()) - n

def serial(e, m=16):
    p0, p1, p2 = _psi2(e, m), _psi2(e, m - 1), _psi2(e, m - 2)
    d1 = p0 - p1; d2 = p0 - 2 * p1 + p2
    return igamc(2 ** (m - 2), d1 / 2), igamc(2 ** (m - 3), d2 / 2)

def dft(e):
    n = len(e); x = 2 * e.astype(np.float64) - 1
    mod = np.abs(np.fft.fft(x))[: n // 2]
    T = math.sqrt(math.log(1 / 0.05) * n); N0 = 0.95 * n / 2; N1 = (mod < T).sum()
    d = (N1 - N0) / math.sqrt(n * 0.95 * 0.05 / 4)
    return math.erfc(abs(d) / math.sqrt(2))

def run_all(e):
    s1, s2 = serial(e)
    return {"Frequency": monobit(e), "BlockFrequency": block_frequency(e), "Runs": runs(e),
            "LongestRun": longest_run(e), "CusumFwd": cusum(e, 0), "CusumRev": cusum(e, 1),
            "ApproxEntropy": approx_entropy(e), "Serial1": s1, "Serial2": s2, "FFT": dft(e),
            "Rank": rank_test(e), "NonOverlappingTemplate": non_overlapping_template(e)}

# Rank test (SP 800-22 Rev 1a, 2.5): 32x32 binary matrices over GF(2)
def _gf2_rank(M):
    M = M.copy(); rows, cols = M.shape; r = 0
    for c in range(cols):
        piv = None
        for i in range(r, rows):
            if M[i, c]: piv = i; break
        if piv is None: continue
        if piv != r: M[[r, piv]] = M[[piv, r]]
        sel = M[r+1:, c].astype(bool)
        if sel.any(): M[r+1:][sel] ^= M[r]
        r += 1
        if r == rows: break
    return r

def _rank_packed(rows):
    """GF(2) rank of 32 rows given as 32-bit integers."""
    r = 0
    for bit in range(31, -1, -1):
        mask = 1 << bit
        piv = -1
        for i in range(r, len(rows)):
            if rows[i] & mask: piv = i; break
        if piv < 0: continue
        rows[r], rows[piv] = rows[piv], rows[r]
        for i in range(r + 1, len(rows)):
            if rows[i] & mask: rows[i] ^= rows[r]
        r += 1
        if r == len(rows): break
    return r

def rank_test(e, Q=32, M=32):
    N = len(e) // (Q * M)
    if N == 0: return 1.0
    words = np.packbits(e[:N*Q*M]).view(">u4").reshape(N, Q)
    f = [0, 0, 0]                                  # full, full-1, lower
    for b in words:
        r = _rank_packed([int(x) for x in b])
        f[0 if r == M else (1 if r == M-1 else 2)] += 1
    # exact probabilities (SP 800-22 3.5), not the rounded ones printed in 2.5
    p = (0.28878809515384113, 0.5775761901732048, 0.13363571467295401)
    chi = sum((f[i] - p[i]*N)**2 / (p[i]*N) for i in range(3))
    return math.exp(-chi/2)

# Non-overlapping template matching (SP 800-22 Rev 1a, 2.7)
def non_overlapping_template(e, template=(0,0,0,0,0,0,0,0,1), N=8):
    n = len(e); M = n // N
    m = len(template); t = np.array(template, dtype=np.uint8)
    mu = (M - m + 1) / (2**m)
    var = M * (1/(2**m) - (2*m - 1)/(2**(2*m)))
    W = np.empty(N)
    for j in range(N):
        blk = e[j*M:(j+1)*M]; cnt = 0; i = 0
        win = np.lib.stride_tricks.sliding_window_view(blk, m)
        hit = np.all(win == t, axis=1)
        while i <= M - m:                          # non-overlapping: skip m on a hit
            if hit[i]: cnt += 1; i += m
            else: i += 1
        W[j] = cnt
    chi = float((((W - mu) ** 2) / var).sum())
    return igamc(N/2, chi/2)

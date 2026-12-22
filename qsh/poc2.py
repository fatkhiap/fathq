"""Experiment A (and B-E for QSH): key recovery from RFC 8937 coins once Shor gives the signing key.

Shor and the RNG failure are simulated (20-bit group, ENT-bit seed); the KEM,
KDFs and hedges are real. The attacker only gets a PublicBundle.
"""
import os, sys, json, time, hashlib, struct, statistics
from multiprocessing import Pool
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import qsh, hhk

HERE = os.path.dirname(os.path.abspath(__file__))
NPROC = 4

# weak RNG model
def weak_rng(seed):
    """Broken RNG whose whole output is fixed by the seed."""
    st = {"i": 0}
    def rng(n):
        out = qsh._expand(b"weak", struct.pack(">II", seed, st["i"]), n)
        st["i"] += 1
        return out
    return rng

def weak_r_os(seed, L=32):
    """First rng(L) output for a seed."""
    return qsh._expand(b"weak", struct.pack(">II", seed, 0), L)

class PublicBundle(dict):
    """What a passive attacker has."""
    FIELDS = ("pk", "nonce", "ct", "sig_p", "sig_q", "sig_g", "sig_pk", "ent", "tag1")
    def __init__(self, **kw):
        assert set(kw) == set(self.FIELDS), sorted(set(kw) ^ set(self.FIELDS))
        super().__init__(**kw)

def bundle_of(signer, pk, nonce, ct, ent):
    return PublicBundle(pk=pk, nonce=nonce, ct=ct, sig_p=signer.p, sig_q=signer.q,
                        sig_g=signer.g, sig_pk=signer.pk, ent=ent, tag1=b"QSH tag1")

def shor_recover(b):
    """Stand-in for Shor: brute-force dlog from the public key."""
    cur = 1
    for x in range(1, b["sig_q"]):
        cur = cur * b["sig_g"] % b["sig_p"]
        if cur == b["sig_pk"]:
            return x
    return None

def _sig_prk_factory(b, sk):
    s = qsh.ToySchnorr.__new__(qsh.ToySchnorr)
    s.p, s.q, s.g, s.sk = b["sig_p"], b["sig_q"], b["sig_g"], sk
    s.pk = pow(s.g, sk, s.p)
    sig = s.sign(b["tag1"])
    return hashlib.sha3_256(sig).digest()

# candidate coins per mode
def coins_rfc8937(salt, seed, n=64):
    prk = qsh._extract(salt, weak_r_os(seed))
    return qsh._expand(prk, struct.pack(">Q", 0), n)

def coins_static(hedge_key, ctr, seed, n=64):
    return qsh._expand(hedge_key, qsh._lp(b"coins", struct.pack(">Q", ctr), weak_r_os(seed)), n)

def coins_qsh(H, peer_bind, seed, n=64):
    return qsh._expand(H, qsh._lp(b"coins", weak_r_os(seed), peer_bind), n)

def _scan(job):
    lo, hi, mode, arg, ct_tail = job
    for s in range(lo, hi):
        if mode == "rfc8937":
            c = coins_rfc8937(arg, s)
        elif mode == "static":
            c = coins_static(arg[0], arg[1], s)
        else:
            c = coins_qsh(arg[0], arg[1], s)
        if hhk._x_pub(c[32:]) == ct_tail:
            return s
    return None

def search(mode, arg, b, budget=None, nproc=NPROC):
    """Return (seed, guesses, seconds) for a seed that reproduces the ciphertext."""
    space = budget if budget is not None else (1 << b["ent"])
    ct_tail = b["ct"][-32:]
    chunk = max(1024, space // (nproc * 16))
    jobs = [(lo, min(lo + chunk, space), mode, arg, ct_tail) for lo in range(0, space, chunk)]
    t = time.perf_counter()
    tried = 0
    with Pool(nproc) as pool:
        for job, res in zip(jobs, pool.imap(_scan, jobs)):
            tried += job[1] - job[0]
            if res is not None:
                pool.terminate()
                return res, tried, time.perf_counter() - t
    return None, tried, time.perf_counter() - t

# guarded: spawn/forkserver workers re-import this module
if __name__ == "__main__":
    R = {"note": {
            "simulated": ["Shor's algorithm (brute-force dlog in a group of order ~2^20)",
                          "RNG failure (ENT-bit seed, structure known to the attacker)"],
            "real": ["ML-KEM-768", "X25519", "KDF", "RFC 8937 hedge", "static hedge", "QSH"],
            "attacker_data": list(PublicBundle.FIELDS),
            "filter": "the last 32 ciphertext octets are the ephemeral X25519 public key, which is public"}}
    T0 = time.perf_counter()

    # A. RFC 8937 against a quantum attacker, several space sizes and seeds
    A = {}
    PLAN = ((16, 2),) if os.environ.get("POC_FAST") else ((16, 10), (20, 5), (24, 3))
    for ent, trials in PLAN:
        rows = []
        for t_i in range(trials):
            signer = qsh.ToySchnorr(bits=20, seed=b"cert-key-%d-%d" % (ent, t_i))
            pk, sk = qsh.keygen(os.urandom)                  # the peer has a healthy RNG
            nonce = os.urandom(32)
            true_seed = int.from_bytes(os.urandom(4), "big") % (1 << ent)
            ct_r, ss_r = qsh.encaps(qsh.HedgeRFC8937(signer), pk, weak_rng(true_seed), nonce)
            b = bundle_of(signer, pk, nonce, ct_r, ent)

            t = time.perf_counter(); x = shor_recover(b); t_shor = time.perf_counter() - t
            assert x == signer.sk
            salt = _sig_prk_factory(b, x)
            found, tried, secs = search("rfc8937", salt, b)
            ok = False
            if found is not None:                            # confirm with a full encapsulation
                c = coins_rfc8937(salt, found)
                ct2, ss2 = hhk._encaps_from_coins(qsh.LABEL, b["pk"], c[32:], c[:32])
                ok = (ct2 == ct_r and ss2 == ss_r)
            rows.append({"seed": true_seed, "found": found, "session_key_matches": ok,
                         "guesses": tried, "search_seconds": round(secs, 1),
                         "shor_seconds": round(t_shor, 3)})
        g = [r["guesses"] for r in rows]; sec = [r["search_seconds"] for r in rows]
        A[f"{ent}_bit"] = {"trials": trials,
                           "succeeded": sum(r["session_key_matches"] for r in rows),
                           "guesses_median": int(statistics.median(g)),
                           "guesses_min": min(g), "guesses_max": max(g),
                           "seconds_median": round(statistics.median(sec), 1),
                           "space": 1 << ent, "details": rows}
        print("A", ent, A[f"{ent}_bit"]["succeeded"], "/", trials, flush=True)
    R["A_rfc8937_quantum_attacker"] = A

    # A-neg-1. negative control: healthy RNG
    signer = qsh.ToySchnorr(bits=20, seed=b"cert-key-healthy")
    pk, sk = qsh.keygen(os.urandom); nonce = os.urandom(32)
    ct_h, ss_h = qsh.encaps(qsh.HedgeRFC8937(signer), pk, os.urandom, nonce)
    b = bundle_of(signer, pk, nonce, ct_h, 16)
    salt = _sig_prk_factory(b, shor_recover(b))
    found, tried, secs = search("rfc8937", salt, b)
    R["A_negative_control_healthy_rng"] = {"found": found, "guesses": tried,
                                           "seconds": round(secs, 1),
                                           "conclusion": "healthy RNG: the attack fails even with sk recovered"}
    print("A-neg1", found, flush=True)

    # A-neg-2. negative control: no Shor step (quantum-safe signing key)
    signer = qsh.ToySchnorr(bits=20, seed=b"cert-key-pq")
    pk, sk = qsh.keygen(os.urandom); nonce = os.urandom(32)
    true_seed = int.from_bytes(os.urandom(4), "big") % (1 << 16)
    ct_r, ss_r = qsh.encaps(qsh.HedgeRFC8937(signer), pk, weak_rng(true_seed), nonce)
    b = bundle_of(signer, pk, nonce, ct_r, 16)
    wrong = 1 + int.from_bytes(os.urandom(8), "big") % (b["sig_q"] - 1)   # sk not recovered
    salt_wrong = _sig_prk_factory(b, wrong)
    found, tried, secs = search("rfc8937", salt_wrong, b)
    R["A_negative_control_no_shor"] = {"found": found, "guesses": tried,
                                       "seconds": round(secs, 1),
                                       "conclusion": "without key recovery a weak RNG alone is not enough"}
    print("A-neg2", found, flush=True)

    # B. same weak RNG, attacker off the device
    dev = os.urandom(32)
    Bres = {}
    pk, sk = qsh.keygen(os.urandom); nonce = os.urandom(32)
    true_seed = int.from_bytes(os.urandom(4), "big") % (1 << 16)
    for nm, ctor, mode, arg in (
            ("static", lambda: qsh.HedgeStatic(dev), "static", None),
            ("qsh",    lambda: qsh.HedgeQSH(dev),    "qsh",    None)):
        h = ctor()
        ct_r, ss_r = qsh.encaps(h, pk, weak_rng(true_seed), nonce)
        b = bundle_of(qsh.ToySchnorr(bits=20, seed=b"unused"), pk, nonce, ct_r, 16)
        if nm == "static":
            guess_arg = (qsh.HedgeStatic(os.urandom(32)).hedge_key, 0)       # secret unknown
        else:
            guess_arg = (qsh.HedgeQSH(os.urandom(32)).H, qsh.peer_bind(pk, nonce))
        found, tried, secs = search(mode, guess_arg, b)
        Bres[nm] = {"found": found, "guesses": tried, "seconds": round(secs, 1)}
        print("B", nm, found, flush=True)
    # positive control: attacker gets the device secret
    h = qsh.HedgeStatic(dev); ct_r, ss_r = qsh.encaps(h, pk, weak_rng(true_seed), nonce)
    found, tried, secs = search("static", (qsh.HedgeStatic(dev).hedge_key, 0),
                                bundle_of(qsh.ToySchnorr(bits=20, seed=b"unused"), pk, nonce, ct_r, 16))
    Bres["positive_control_static_secret_known"] = {"found": found, "guesses": tried,
                                                    "seconds": round(secs, 1)}
    print("B-pos", found, flush=True)
    R["B_off_device_attacker"] = Bres

    # C. device seized later: are past sessions safe?
    C = {}
    NPAST = 2 if os.environ.get("POC_FAST") else 3
    # static: one hedge_key for every session
    h = qsh.HedgeStatic(dev)
    past = []
    for i in range(NPAST):
        s_i = int.from_bytes(os.urandom(4), "big") % (1 << 16)
        ct_i, ss_i = qsh.encaps(h, pk, weak_rng(s_i), nonce)
        past.append((ct_i, ss_i, i))
    leaked_key, _ = h.snapshot()
    rec = 0
    for ct_i, ss_i, ctr in past:
        f, _, _ = search("static", (leaked_key, ctr),
                         bundle_of(qsh.ToySchnorr(bits=20, seed=b"unused"), pk, nonce, ct_i, 16))
        rec += f is not None
    C["static_past_sessions_recovered"] = f"{rec}/{NPAST}"
    print("C static", rec, flush=True)

    # qsh: H_i is erased after use; the device only holds H_j
    h = qsh.HedgeQSH(dev)
    past, states = [], []
    for i in range(NPAST):
        states.append(h.snapshot()[0])                       # kept only for the positive control
        s_i = int.from_bytes(os.urandom(4), "big") % (1 << 16)
        ct_i, ss_i = qsh.encaps(h, pk, weak_rng(s_i), nonce)
        past.append((ct_i, ss_i))
    leaked_H, leaked_i = h.snapshot()
    pb = qsh.peer_bind(pk, nonce)
    rec = 0
    for ct_i, ss_i in past:
        f, _, _ = search("qsh", (leaked_H, pb),
                         bundle_of(qsh.ToySchnorr(bits=20, seed=b"unused"), pk, nonce, ct_i, 16))
        rec += f is not None
    C["qsh_past_sessions_recovered"] = f"{rec}/{NPAST}"
    print("C qsh", rec, flush=True)
    # positive control: attacker gets H_i of the first session
    f, tried, secs = search("qsh", (states[0], pb),
                            bundle_of(qsh.ToySchnorr(bits=20, seed=b"unused"), pk, nonce, past[0][0], 16))
    C["positive_control_qsh_H_i_known"] = {"found": f, "guesses": tried, "seconds": round(secs, 1)}
    print("C-pos", f, flush=True)
    C["note"] = ("static: one hedge key for all sessions, so the whole past opens; "
                 "qsh: H_i is erased, only H_j remains on the device")
    R["C_device_seizure"] = C

    # D. state rollback, measured on the coins
    D = {}
    pk2, _ = qsh.keygen(os.urandom)
    for nm, ctor in (("rfc8937", lambda: qsh.HedgeRFC8937(qsh.ToySchnorr(bits=20, seed=b"roll"))),
                     ("static",  lambda: qsh.HedgeStatic(dev)),
                     ("qsh",     lambda: qsh.HedgeQSH(dev))):
        h = ctor()
        snap = h.snapshot() if hasattr(h, "snapshot") else (h.ctr,)
        pb1 = qsh.peer_bind(pk, nonce)
        c1 = h.coins(weak_rng(true_seed), pb1, 64)
        def restore(obj, s):
            if hasattr(obj, "restore"): obj.restore(s)
            else: obj.ctr = s[0]
        restore(h, snap); c_same = h.coins(weak_rng(true_seed), pb1, 64)
        restore(h, snap); c_other = h.coins(weak_rng(true_seed), qsh.peer_bind(pk2, b"lain"), 64)
        restore(h, snap); c_fresh = h.coins(weak_rng(true_seed), qsh.peer_bind(pk, os.urandom(32)), 64)
        D[nm] = {"replay_same_peer": c_same == c1,
                 "replay_other_peer": c_other == c1,
                 "replay_fresh_nonce": c_fresh == c1}
    R["D_rollback_on_coins"] = D
    print("D", D, flush=True)

    # E. a flow that mimics hybrid TLS 1.3 (X25519MLKEM768)
    def tls_derive(ss, transcript):
        early = qsh._extract(b"\x00" * 32, b"\x00" * 32)
        derived = qsh._expand(early, b"derived", 32)
        hs = qsh._extract(derived, ss)
        th = hashlib.sha3_256(transcript).digest()
        return qsh._expand(hs, b"c hs traffic" + th, 32)

    E = {}
    for nm, ctor in (("rfc8937", lambda sg: qsh.HedgeRFC8937(sg)),
                     ("qsh",     lambda sg: qsh.HedgeQSH(dev))):
        sg = qsh.ToySchnorr(bits=20, seed=b"tls-server-cert")
        c_rand, s_rand = os.urandom(32), os.urandom(32)      # ClientHello/ServerHello random
        pk_c, sk_c = qsh.keygen(os.urandom)                  # client key_share, healthy RNG
        seed = int.from_bytes(os.urandom(4), "big") % (1 << 16)
        hedge_nonce = c_rand + s_rand                        # handshake nonce, public
        ct_s, ss_s = qsh.encaps(ctor(sg), pk_c, weak_rng(seed), hedge_nonce)   # server encaps
        assert qsh.decaps(sk_c, ct_s) == ss_s
        transcript = c_rand + s_rand + pk_c + ct_s
        key_true = tls_derive(ss_s, transcript)
        b = bundle_of(sg, pk_c, hedge_nonce, ct_s, 16)
        if nm == "rfc8937":
            arg, mode = _sig_prk_factory(b, shor_recover(b)), "rfc8937"
        else:
            arg, mode = (qsh.HedgeQSH(os.urandom(32)).H, qsh.peer_bind(pk_c, hedge_nonce)), "qsh"
        f, tried, secs = search(mode, arg, b)
        key_atk = None
        if f is not None:
            c = coins_rfc8937(arg, f) if mode == "rfc8937" else coins_qsh(arg[0], arg[1], f)
            ct2, ss2 = hhk._encaps_from_coins(qsh.LABEL, pk_c, c[32:], c[:32])
            key_atk = tls_derive(ss2, c_rand + s_rand + pk_c + ct2)
        E[nm] = {"seed_found": f, "guesses": tried, "seconds": round(secs, 1),
                 "handshake_traffic_key_recovered": key_atk == key_true}
        print("E", nm, E[nm]["handshake_traffic_key_recovered"], flush=True)
    E["note"] = ("The server encapsulates to the client key_share, exactly as "
                 "X25519MLKEM768 does in TLS 1.3, and the server holds the "
                 "long-term signing key that RFC 8937 hedges with.")
    R["E_tls13_hybrid_flow"] = E

    R["total_seconds"] = round(time.perf_counter() - T0, 1)
    json.dump(R, open(os.path.join(HERE, "results", "poc2_fast.json" if os.environ.get("POC_FAST") else "poc2.json"), "w"), indent=2, ensure_ascii=False)
    print("DONE", R["total_seconds"], "s")

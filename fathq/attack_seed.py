"""Leaked provisioned seed: A broken RNG + seed, B healthy RNG + seed, C final state only."""
import json
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fathq  # noqa: E402

E_BITS = 16
SESSIONS = 5
SEED = bytes(range(32))


def weak_rng(e, trace):
    def f(n):
        v = int.from_bytes(os.urandom(4), "big") % (1 << e)
        trace.append(v)
        return fathq._xof(b"rng-rusak" + struct.pack(">I", v), n)
    return f


def candidate(v, n):
    return fathq._xof(b"rng-rusak" + struct.pack(">I", v), n)


def run_victim(rng, n_sessions):
    h = fathq.HedgeFATHQ(SEED, fork_safe=False)
    record = []
    for _ in range(n_sessions):
        pb = fathq.peer_bind(os.urandom(32), os.urandom(32))
        h.begin_session(rng, pb)     # one handshake uses all three draws
        c = h.coins(rng, pb, 64)
        h.coins(rng, pb, 64)
        h.coins(rng, pb, 64)
        record.append({"pb": pb, "coins0": c})
    return h.snapshot(), record


def walk_chain(record, limit):
    """Walk the chain forward from S_0 by guessing r_os."""
    S = fathq._xof(fathq._lp(fathq.DOM, b"root", SEED), 32)
    pfx = fathq._lp(fathq.DOM, b"sesi") + struct.pack(">I", 32)
    l32 = struct.pack(">I", 32)
    need = 3 * 64 + 32
    found, guesses = [], []
    for r in record:
        hit = None
        for v in range(limit):
            out = fathq._xof(pfx + S + l32 + candidate(v, 32) + l32 + r["pb"], need)
            if out[:64] == r["coins0"]:
                hit = (v, out)
                break
        if hit is None:
            found.append(False)
            break
        found.append(True)
        guesses.append(hit[0] + 1)
        S = hit[1][-32:]             # the chain advances without touching the device
    return found, guesses


def main():
    out = {}

    t0 = time.perf_counter()
    _, rec = run_victim(weak_rng(E_BITS, []), SESSIONS)
    found, guesses = walk_chain(rec, 1 << E_BITS)
    out["A_broken_rng_seed_leaked"] = {
        "entropy_bits": E_BITS,
        "sessions": SESSIONS,
        "sessions_opened": sum(found),
        "guesses_per_session": guesses,
        "seconds": round(time.perf_counter() - t0, 2),
    }

    t0 = time.perf_counter()
    _, rec = run_victim(os.urandom, SESSIONS)
    found_b, _ = walk_chain(rec, 1 << E_BITS)
    out["B_healthy_rng_seed_leaked"] = {
        "sessions": SESSIONS,
        "sessions_opened": sum(found_b),
        "guess_limit": 1 << E_BITS,
        "seconds": round(time.perf_counter() - t0, 2),
    }

    snap, rec = run_victim(weak_rng(E_BITS, []), SESSIONS)
    S_final = snap[0]
    hits = sum(1 for r in rec
               if fathq._xof(fathq._lp(fathq.DOM, b"root", S_final), 32)[:8] == r["coins0"][:8])
    out["C_no_seed_final_state_only"] = {
        "sessions": SESSIONS,
        "sessions_opened": hits,
        "note": "the final state does not open past sessions (Theorem 2)",
    }

    p = "results/attack_seed.json"
    json.dump(out, open(p, "w"), indent=1)
    for k, v in out.items():
        print(k, "->", v)
    print("written:", p)


if __name__ == "__main__":
    main()

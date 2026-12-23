#!/usr/bin/env bash
# Tests of the current construction (KMACXOF256, 256-octet state).
#   bash run-v2.sh            # about 10 minutes; logs in log/, summary in log/SUMMARY.txt
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")"
ROOT="$(pwd)"
export GOTOOLCHAIN=local
mkdir -p log fathq/results tls-impl-fathq/results/trials
SUMMARY="$ROOT/log/SUMMARY.txt"
: > "$SUMMARY"
fails=0
note() { printf '%-6s %-28s %s\n' "$1" "$2" "$3" | tee -a "$SUMMARY"; [ "$1" = FAIL ] && fails=$((fails+1)); return 0; }

python3 -c 'import numpy, kyber_py, cryptography, Crypto' 2>/dev/null || {
  echo "Missing Python packages: pip install -r requirements.txt"; exit 1; }
echo "Start $(date '+%Y-%m-%d %H:%M:%S'), $(python3 --version), $(go version | cut -d' ' -f3), $(nproc) cores" | tee -a "$SUMMARY"

# 0. known-answer vectors: NIST KMAC256 samples, then Python and Go against each other
(cd fathq && python3 kat_fathq.py) > log/kat_py.log 2>&1 && grep -q "formulas: yes" log/kat_py.log \
  && note PASS "KAT Python" "" || note FAIL "KAT Python" "see log/kat_py.log"
cmp -s fathq/results/kat_fathq.json reference/fathq/kat_fathq.json \
  && note PASS "KAT equals reference" "" || note FAIL "KAT equals reference" "vectors differ from reference/"
(cd tls-impl-fathq && go test ./hedge) > log/kat_go.log 2>&1 \
  && note PASS "KAT Go" "" || note FAIL "KAT Go" "see log/kat_go.log"
(cd fathq/gobench && go test -run Fathq .) >> log/kat_go.log 2>&1 \
  && note PASS "KAT Go microbenchmark" "" || note FAIL "KAT Go microbenchmark" "see log/kat_go.log"

# 1. basic properties
(cd fathq && python3 test_fathq.py) > log/test_fathq.log 2>&1 && grep -q "^FAILED: none" log/test_fathq.log \
  && note PASS test_fathq "" || note FAIL test_fathq "see log/test_fathq.log"

# 2. fork and concurrency (plus the other attack rows)
(cd fathq && python3 attack_fathq.py) > log/attack_fathq.log 2>&1
r="$(python3 - <<'PY'
import json
d = json.load(open('fathq/results/attack_fathq.json'))
must = {'Fork: parent and child emit the same coins',
        'Fork on RFC 8937: parent and child are equal',
        'Thread race, forced schedule'}
either = {'Thread race: some coins are issued twice'}   # depends on scheduling
statistical = {'Pieces of the old state appear in the coins',
               'Cross-session correlation: unbalanced bits',
               'Cross-session correlation: excess repeated 4-octet blocks',
               'Timing depends on the state value'}
broken = {x['name'] for x in d['results'] if x['broken']}
if not must <= broken or broken - must - either - statistical:
    print('FAIL unexpected pattern: %s' % sorted(broken))
elif broken & statistical:
    print('CHECK statistical detector fired (false alarm <= 0.1%%): %s' % sorted(broken & statistical))
else:
    print('PASS fork and forced race break without the mitigations, hold with them')
PY
)"
note "${r%% *}" attack_fathq "${r#* }"

# 3. seed attack (chain walk with a leaked seed)
(cd fathq && python3 attack_seed.py) > log/attack_seed.log 2>&1
r="$(python3 -c "
import json; d=json.load(open('fathq/results/attack_seed.json'))
ok = d['A_broken_rng_seed_leaked']['sessions_opened']==5 and d['B_healthy_rng_seed_leaked']['sessions_opened']==0 and d['C_no_seed_final_state_only']['sessions_opened']==0
print('PASS 5/0/0' if ok else 'FAIL %s' % d)")"
note "${r%% *}" attack_seed "${r#* }"

# 4. forward security on real TLS 1.3 handshakes
bash tls-impl-fathq/run-tls.sh build > log/tls_build.log 2>&1 || note FAIL "tls build" "see log/tls_build.log"
bash tls-impl-fathq/run-tls.sh forward > log/tls_forward.log 2>&1
r="$(python3 - <<'PY'
import json
R = 'tls-impl-fathq/results/'
st = [json.load(open(R + 'fwd_static_%d.json' % i))['past_session_recovered'] for i in (1, 2, 3)]
fq = [json.load(open(R + 'fwd_fathq_%d.json' % i))['past_session_recovered'] for i in (1, 2, 3)]
pc = [json.load(open(R + 'forward_fathq_poscontrol_%d.json' % i))['past_session_recovered'] for i in (1, 2, 3)]
ok = all(st) and not any(fq) and all(pc)
print('%s static %d/3, FATH-Q %d/3, positive control %d/3' % ('PASS' if ok else 'FAIL', sum(st), sum(fq), sum(pc)))
PY
)"
note "${r%% *}" "TLS forward security" "${r#* }"

# 5. hedge cost in Go
(cd fathq/gobench && go run .) > log/gobench.log 2>&1 \
  && note DONE "Go hedge cost" "$(grep -E '^fathq ' log/gobench.log | tr -s ' ')" || note FAIL "Go hedge cost" "see log/gobench.log"

# 6. TLS handshake cost, 2,000 paired rounds
bash tls-impl-fathq/run-tls.sh bench > log/tls_bench.log 2>&1 \
  && note DONE "TLS handshake cost" "$(grep -E '^(fathq_volatile|rfc8937_cached)' log/tls_bench.log | awk '{print $1, $3, $8}' | tr '\n' ' ')" \
  || note FAIL "TLS handshake cost" "see log/tls_bench.log"

echo "End $(date '+%H:%M:%S'). FAIL: $fails" | tee -a "$SUMMARY"

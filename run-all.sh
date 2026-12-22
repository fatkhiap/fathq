#!/usr/bin/env bash
# Run every FATH-Q test in order and write a pass/fail summary.
#   bash run-all.sh                        # Python tests (about 6 minutes on 4 cores)
#   bash run-all.sh --with-go              # plus the Go tests and the TLS harness (about 3 more minutes)
#   bash run-all.sh --with-go --repeat     # plus 200 runs of the statistical detectors (about 3 more)
#   bash run-all.sh --with-go --poc2       # plus Python experiment A, Tables 2 and 3 (about 7 more)
# Per-step logs go to log/; the summary is log/SUMMARY.txt.
# Activate the virtualenv first (see README.md, Setup).
set -uo pipefail
cd "$(dirname "$(readlink -f "$0")")"
ROOT="$(pwd)"
WITH_GO=0; REPEAT=0; POC2=0
for a in "$@"; do
  case "$a" in --with-go) WITH_GO=1 ;; --repeat) REPEAT=1 ;; --poc2) POC2=1 ;; esac
done
mkdir -p log fathq/results tls-impl-fathq/results qsh/results
SUMMARY="$ROOT/log/SUMMARY.txt"
: > "$SUMMARY"
failed=0

note() { printf '%-7s %-26s %s\n' "$1" "$2" "$3" | tee -a "$SUMMARY"; [ "$1" = "FAIL" ] && failed=$((failed+1)); return 0; }

step() {  # step <name> <command...>  (run from fathq/)
  local name="$1"; shift
  local start=$SECONDS
  (cd "$ROOT/fathq" && "$@") > "$ROOT/log/$name.log" 2>&1
  echo "$? $((SECONDS-start))"
}

python3 -c 'import numpy, kyber_py, cryptography' 2>/dev/null || {
  echo "Python packages missing. Activate the virtualenv: source ~/venv-fathq/bin/activate"; exit 1; }

echo "Start $(date '+%Y-%m-%d %H:%M:%S'), $(python3 --version), $(nproc) cores" | tee -a "$SUMMARY"

# A1, A2: FATH-Q properties and the C2/C3 options; pass if the last line is "FAILED: none"
for s in test_fathq test_v3; do
  read -r code dt < <(step "$s" python3 "$s.py")
  if [ "$code" = 0 ] && grep -q "^FAILED: none" "log/$s.log"; then note PASS "$s" "(${dt} s)"
  else note FAIL "$s" "exit $code; see log/$s.log"; fi
done

# A3: active attacks. Only the three unmitigated conditions should break.
read -r code dt < <(step attack_fathq python3 attack_fathq.py)
res_a3="$(python3 - <<'PY'
import json
d = json.load(open('fathq/results/attack_fathq.json'))
must = {'Fork: parent and child emit the same coins',
        'Fork on RFC 8937: parent and child are equal',
        'Thread race, forced schedule'}
statistical = {'Pieces of the old state appear in the coins',
               'Cross-session correlation: unbalanced bits',
               'Cross-session correlation: excess repeated 4-octet blocks',
               'Timing depends on the state value'}
broken = {x['name'] for x in d['results'] if x['broken']}
if not must <= broken or broken - must - statistical:
    print('FAIL unexpected BROKEN pattern: %s' % sorted(broken))
elif broken & statistical:
    print('CHECK a statistical detector fired (false alarm, <= 0.1%% per detector): %s' % sorted(broken & statistical))
else:
    print('PASS the 3 unmitigated conditions break, the other 10 hold, the timing control is detected')
PY
)"
[ "$code" = 0 ] || res_a3="FAIL exit $code"
note "${res_a3%% *}" attack_fathq "${res_a3#* } (${dt} s)"

# A4: test vectors; B0: sts.py against the NIST worked examples
for s in kat_fathq validate_sts; do
  read -r code dt < <(step "$s" python3 "$s.py")
  [ "$code" = 0 ] && note PASS "$s" "(${dt} s) $(tail -1 log/$s.log)" || note FAIL "$s" "see log/$s.log"
done

# C1 key-recovery PoC, D1 leaked seed: judged by compare.py
for s in poc3 attack_seed; do
  read -r code dt < <(step "$s" python3 "$s.py")
  [ "$code" = 0 ] && note DONE "$s" "(${dt} s) judged by compare.py" || note FAIL "$s" "exit $code; see log/$s.log"
done

# C2 Python experiment A (optional, about 7 minutes): judged by compare.py
if [ "$POC2" = 1 ]; then
  read -r code dt < <(step poc2 python3 ../qsh/poc2.py)
  [ "$code" = 0 ] && note DONE poc2 "(${dt} s) judged by compare.py" || note FAIL poc2 "exit $code; see log/poc2.log"
fi

# B1-B3 randomness: 100 sequences, 300-sequence recheck, 1,000-sequence calibration
read -r code dt < <(step test_randomness python3 test_randomness.py)
[ "$code" = 0 ] && note DONE test_randomness "(${dt} s) judged by compare.py" || note FAIL test_randomness "exit $code"
for a in fathq_healthy_rng fathq_broken_rng; do
  read -r code dt < <(step "recheck_$a" python3 recheck_marginal.py "$a")
  [ "$code" = 0 ] && note DONE "recheck $a" "(${dt} s)" || note FAIL "recheck $a" "exit $code"
done
read -r code dt < <(step calibrate_sts python3 calibrate_sts.py)
[ "$code" = 0 ] && note DONE calibrate_sts "(${dt} s) judged by compare.py" || note FAIL calibrate_sts "exit $code"

# E Python benchmarks (timings, no pass/fail)
for s in bench_block bench_fathq bench_durable bench_v3; do
  read -r code dt < <(step "$s" python3 "$s.py")
  [ "$code" = 0 ] && note DONE "$s" "(${dt} s)" || note FAIL "$s" "exit $code"
done

if [ $WITH_GO = 1 ]; then
  if ! command -v go > /dev/null; then note FAIL go "go not found (see README.md, Setup)"
  else
    m=$SECONDS
    (cd tls-impl-fathq && go test ./hedge) > log/go_kat.log 2>&1 \
      && note PASS "go test (test vectors)" "($((SECONDS-m)) s)" || note FAIL "go test (test vectors)" "see log/go_kat.log"
    m=$SECONDS
    (cd fathq/gobench && go run .) > log/gobench.log 2>&1 && (cd fathq && python3 stats_go.py) >> log/gobench.log 2>&1 \
      && note DONE gobench "($((SECONDS-m)) s)" || note FAIL gobench "see log/gobench.log"
    m=$SECONDS
    bash tls-impl-fathq/run-tls.sh all > log/tls.log 2>&1 \
      && note DONE tls "($((SECONDS-m)) s) judged by compare.py" || note FAIL tls "see log/tls.log"
  fi
fi

if [ $REPEAT = 1 ]; then
  read -r code dt < <(step attack_fathq_repeat python3 attack_fathq.py --repeat 200)
  [ "$code" = 0 ] && note DONE "attack_fathq --repeat 200" "(${dt} s) judged by compare.py" || note FAIL "attack_fathq --repeat" "exit $code"
fi

echo | tee -a "$SUMMARY"
python3 compare.py > log/compare.txt 2>&1
grep '^Summary' log/compare.txt | tee -a "$SUMMARY"
echo "Finished $(date '+%H:%M:%S'). Failed steps: $failed. Details: log/compare.txt" | tee -a "$SUMMARY"
[ $failed = 0 ]

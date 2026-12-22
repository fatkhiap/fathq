#!/usr/bin/env bash
# Real TLS 1.3 harness (Go crypto/tls, X25519MLKEM768).
# Usage:  bash run-tls.sh [build|attack|forward|bench|all]
# All results go to results/ next to this script.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"
DIR="$(pwd)"
BIN="${TLSIMPL_BIN:-$DIR/tlsimpl}"   # set TLSIMPL_BIN if this folder cannot hold executables
mkdir -p results/trials
export GOTOOLCHAIN=local   # do not let go fetch another toolchain behind our back

build() {
  local v
  v="$(go env GOVERSION)"
  if [ "$v" != "go1.27.5" ]; then
    echo "WARNING: installed Go is $v; this harness was written for go1.27.5." >&2
    echo "_stdpatch/ holds copies of the go1.27.5 standard library; other versions may not build." >&2
  fi
  local gr
  gr="$(go env GOROOT)"
  # overlay.json holds absolute paths that depend on where Go and this folder
  # live, so it is rewritten on every build.
  cat > overlay.json <<EOF
{
 "Replace": {
  "$gr/src/crypto/tls/key_schedule.go": "$DIR/_stdpatch/key_schedule.go",
  "$gr/src/crypto/tls/handshake_server_tls13.go": "$DIR/_stdpatch/handshake_server_tls13.go"
 }
}
EOF
  go build -overlay=overlay.json -o "$BIN" .
  echo "built: $BIN"
}

attack() {
  [ -x "$BIN" ] || build
  # 1. The RFC 8937 gap: a quantum attacker (signing key recovered) opens
  #    handshakes made with a weak RNG. 10 x 16 bits, 5 x 20 bits, 3 x 24 bits.
  for spec in 16:10 20:5 24:3; do
    b=${spec%%:*}; n=${spec##*:}
    for i in $(seq 1 "$n"); do
      "$BIN" run -mode rfc8937 -bits "$b" -out "results/trials/hs_${b}_${i}.json" > /dev/null
      "$BIN" attack -in "results/trials/hs_${b}_${i}.json" -out "results/trials/atk_${b}_${i}.json" > /dev/null
      printf 'rfc8937 %s bits, trial %s: ' "$b" "$i"
      grep -o '"handshake_traffic_secret_matches_keylog": [a-z]*' "results/trials/atk_${b}_${i}.json"
    done
  done
  # 2. Control: RFC 8937 without the signing key (classical attacker) must fail.
  "$BIN" run -mode rfc8937 -bits 16 -out results/hs_rfc8937_16c.json > /dev/null
  "$BIN" attack -in results/hs_rfc8937_16c.json -shor=false -out results/atk_rfc8937_16_noshor.json > /dev/null
  # 3. Control: an honest RNG cannot be guessed from a 16-bit seed space.
  "$BIN" run -mode honest -bits 16 -out results/hs_honest_16.json > /dev/null
  "$BIN" attack -in results/hs_honest_16.json -limit 65536 -out results/atk_honest.json > /dev/null
  # 4. FATH-Q with a 16-bit weak RNG: a quantum attacker cannot evaluate the hedge.
  #    Positive control: given the device secret, the same handshake opens.
  "$BIN" run -mode fathq -bits 16 -out results/hs_fathq_16.json > /dev/null
  "$BIN" attack -in results/hs_fathq_16.json -out results/atk_fathq_16_nosecret.json > /dev/null
  "$BIN" attack -in results/hs_fathq_16.json -device-secret -out results/atk_fathq_16_poscontrol.json > /dev/null
  summary
}

summary() {
  python3 - <<'PY'
import glob, json, statistics
out = {}
for b in (16, 20, 24):
    fs = sorted(glob.glob('results/trials/atk_%d_*.json' % b))
    if not fs:
        continue
    d = [json.load(open(f)) for f in fs]
    g = [x['guesses'] for x in d]
    s = [x['seconds'] for x in d]
    out['bits%d' % b] = {
        'runs': len(d),
        'confirmed': sum(1 for x in d if x['handshake_traffic_secret_matches_keylog']),
        'guesses_median': int(statistics.median(g)), 'guesses_min': min(g), 'guesses_max': max(g),
        'seconds_median': round(statistics.median(s), 2),
        'seconds_min': round(min(s), 2), 'seconds_max': round(max(s), 2)}
json.dump(out, open('results/attack_summary.json', 'w'), indent=1)
tot = sum(v['runs'] for v in out.values()); ok = sum(v['confirmed'] for v in out.values())
print('RFC 8937 opened by the quantum attacker: %d of %d handshakes' % (ok, tot))
for n in ('atk_rfc8937_16_noshor', 'atk_honest', 'atk_fathq_16_nosecret', 'atk_fathq_16_poscontrol'):
    try:
        x = json.load(open('results/%s.json' % n))
        print('%-26s opened=%s' % (n, x['handshake_traffic_secret_matches_keylog']))
    except FileNotFoundError:
        pass
PY
}

forward() {
  [ -x "$BIN" ] || build
  # Forward security on real transcripts: the hedge state leaks after three
  # handshakes; can the first session be opened? static: yes; qsh and fathq: no.
  for m in static qsh fathq; do
    for i in 1 2 3; do
      "$BIN" forward -mode "$m" -bits 16 -epochs 3 -out "results/fwd_${m}_${i}.json" > /dev/null
      printf 'forward %-6s #%s: ' "$m" "$i"
      grep -o '"past_session_recovered": [a-z]*' "results/fwd_${m}_${i}.json"
    done
  done
  # Positive control: given the state of that handshake itself, the session opens.
  for i in 1 2 3; do
    "$BIN" forward -mode fathq -pos-control -bits 16 -epochs 3 -out "results/forward_fathq_poscontrol_${i}.json" > /dev/null
    printf 'forward fathq positive control #%s: ' "$i"
    grep -o '"past_session_recovered": [a-z]*' "results/forward_fathq_poscontrol_${i}.json"
  done
}

bench() {
  [ -x "$BIN" ] || build
  "$BIN" bench2 -runs 2000 -out results/bench_handshake_fathq.json
}

case "${1:-all}" in
  build) build ;;
  attack) attack ;;
  forward) forward ;;
  bench) bench ;;
  all) build; attack; forward; bench ;;
  *) echo "usage: bash run-tls.sh [build|attack|forward|bench|all]"; exit 2 ;;
esac

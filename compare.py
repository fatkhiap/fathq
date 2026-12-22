"""Compare your results with reference/.

SAME/DIFF: pass/fail or deterministic values. INFO: timings. CHECK: a thin or
fired statistical result (see the guide).
"""
import glob
import json
import os

ROOT = os.path.dirname(os.path.abspath(__file__))
MINE = {'d': os.path.join(ROOT, 'fathq', 'results'),
        't': os.path.join(ROOT, 'tls-impl-fathq', 'results'),
        'q': os.path.join(ROOT, 'qsh', 'results')}
REF = {'d': os.path.join(ROOT, 'reference', 'fathq'),
       't': os.path.join(ROOT, 'reference', 'tls-impl-fathq'),
       'q': os.path.join(ROOT, 'reference', 'qsh')}
count = {'SAME': 0, 'DIFF': 0, 'INFO': 0, 'CHECK': 0}


def load(where, name, ref=False):
    p = os.path.join((REF if ref else MINE)[where], name)
    if not os.path.exists(p):
        return None
    with open(p, encoding='utf-8') as f:
        return json.load(f)


def row(mark, what, yours, ref=''):
    count[mark] += 1
    s = '%-5s %-58s yours: %s' % (mark, what, yours)
    if ref != '':
        s += '   ref: %s' % ref
    print(s)


def same(what, yours, ref):
    row('SAME' if yours == ref else 'DIFF', what, yours, ref)


def title(t):
    print('\n== %s ==' % t)


def held(b):
    return 'BROKEN' if b else 'holds'


# A. attacks
title('A3. Active attacks on FATH-Q (attack_fathq.json)')
s = load('d', 'attack_fathq.json')
if s is None:
    print('  (not yet)')
else:
    a = {x['name']: x for x in load('d', 'attack_fathq.json', True)['results']}
    statistical = {'Pieces of the old state appear in the coins',
                   'Cross-session correlation: unbalanced bits',
                   'Cross-session correlation: excess repeated 4-octet blocks',
                   'Timing depends on the state value',
                   'Control: timing test misses a deliberately leaky variant'}
    for x in s['results']:
        if x['name'] not in a:
            continue
        if x['name'] in statistical and x['broken'] and not a[x['name']]['broken']:
            row('CHECK', x['name'][:58], held(True) + ' ' + x['note'], held(False))
        else:
            same(x['name'][:58], held(x['broken']), held(a[x['name']]['broken']))
s = load('d', 'attack_fathq_repeat.json')
if s:
    for k, v in s['fired'].items():
        if k == 'timing_control_detected':
            row('SAME' if v == s['runs'] else 'DIFF', 'repeat: timing control detected',
                '%d of %d' % (v, s['runs']), 'every run')
        else:
            row('SAME' if v <= max(2, 3 * s['runs'] * s['alpha_per_detector']) else 'CHECK',
                'repeat: detector %s fired' % k, '%d of %d' % (v, s['runs']),
                'expected %.1f' % (s['runs'] * s['alpha_per_detector']))

title('A4. FATH-Q test vectors (kat_fathq.json)')
s = load('d', 'kat_fathq.json')
if s:
    same('vectors identical to the reference', s == load('d', 'kat_fathq.json', True), True)

# D and C. seed and PoC
title('D. Leaked seed (attack_seed.json)')
s = load('d', 'attack_seed.json')
if s is None:
    print('  (not yet)')
else:
    a = load('d', 'attack_seed.json', True)
    for k in ('A_broken_rng_seed_leaked', 'B_healthy_rng_seed_leaked', 'C_no_seed_final_state_only'):
        same('%s: sessions opened' % k, '%s of %s' % (s[k]['sessions_opened'], s[k]['sessions']),
             '%s of %s' % (a[k]['sessions_opened'], a[k]['sessions']))

title('C. Key-recovery PoC, Python prototype (poc3.json)')
s = load('d', 'poc3.json')
if s is None:
    print('  (not yet)')
else:
    a = load('d', 'poc3.json', True)

    def leaves(x, p=''):
        if isinstance(x, dict):
            for k, v in x.items():
                if k != 'note':
                    yield from leaves(v, p + '/' + k)
        else:
            yield p, x

    ref = dict(leaves(a))
    for p, v in leaves(s):
        if p not in ref:
            continue
        if isinstance(v, (bool, str)):
            same('poc3 ' + p, v, ref[p])
        elif p.endswith('seed_found') or p.endswith('/seed'):
            # the seed is random each run; what counts is whether it was found
            same('poc3 %s found' % p, v is not None, ref[p] is not None)

title('C2. Experiment A, Python prototype (qsh/results/poc2.json), Tables 2 and 3')
s = load('q', 'poc2.json')
if s is None:
    print('  (not yet; step C2 is optional, about 7 minutes)')
else:
    a = load('q', 'poc2.json', True)
    for ent in ('16_bit', '20_bit', '24_bit'):
        x, y = s['A_rfc8937_quantum_attacker'][ent], a['A_rfc8937_quantum_attacker'][ent]
        same('A %s: session keys recovered' % ent, '%d of %d' % (x['succeeded'], x['trials']),
             '%d of %d' % (y['succeeded'], y['trials']))
        same('A %s: every session key matches' % ent, all(r['session_key_matches'] for r in x['details']),
             all(r['session_key_matches'] for r in y['details']))
        row('INFO', 'A %s: median guesses' % ent, x['guesses_median'], y['guesses_median'])
    for k in ('A_negative_control_healthy_rng', 'A_negative_control_no_shor'):
        same(k + ': seed found', s[k]['found'] is not None, a[k]['found'] is not None)
    for k in ('static', 'qsh', 'positive_control_static_secret_known'):
        same('B ' + k + ': found', s['B_off_device_attacker'][k]['found'] is not None,
             a['B_off_device_attacker'][k]['found'] is not None)
    for k in ('static_past_sessions_recovered', 'qsh_past_sessions_recovered'):
        same('C ' + k, s['C_device_seizure'][k], a['C_device_seizure'][k])
    for con in ('rfc8937', 'static', 'qsh'):
        for k, v in s['D_rollback_on_coins'][con].items():
            same('D %s %s' % (con, k), v, a['D_rollback_on_coins'][con][k])
    for con in ('rfc8937', 'qsh'):
        same('E %s: traffic key recovered' % con,
             s['E_tls13_hybrid_flow'][con]['handshake_traffic_key_recovered'],
             a['E_tls13_hybrid_flow'][con]['handshake_traffic_key_recovered'])

# B. randomness
title('B. SP 800-22 randomness tests')
s = load('d', 'validate_sts.json')
if s:
    same('B0 NIST worked examples that match', '%d of %d' % (s['matched'], s['of']), '17 of 17')
s = load('d', 'randomness_fathq.json')
if s:
    a = load('d', 'randomness_fathq.json', True)
    for stream, tests in s['streams'].items():
        if stream == 'urandom':
            k = sum(1 for v in tests.values() if v['uniformity_ok'])
            same('B1 urandom: uniformity passes', '%d/12' % k, '12/12')
            thin = [n for n, v in tests.items() if not v['proportion_in_interval']]
            if thin:
                row('CHECK', 'B1 urandom: thin proportion (normal, random each run)', ', '.join(
                    '%s %s' % (n, tests[n]['passed']) for n in thin))
            continue
        same('B1 %s identical to the reference (seeded)' % stream, tests == a['streams'][stream], True)
for stream in ('fathq_healthy_rng', 'fathq_broken_rng'):
    name = 'randomness_fathq_recheck_%s.json' % stream
    s = load('d', name)
    if s:
        same('B2 300-sequence recheck %s identical' % stream, s['tests'] == load('d', name, True)['tests'], True)
s = load('d', 'calibrate_sts.json')
if s:
    a = load('d', 'calibrate_sts.json', True)
    same('B3 calibration: rejections per statistic identical',
         {k: v['rejected'] for k, v in s['statistics'].items()}
         == {k: v['rejected'] for k, v in a['statistics'].items()}, True)
    same('B3 calibration: every binomial p >= 0.01',
         all(v['p_binomial_vs_1pct'] >= 0.01 for v in s['statistics'].values()), True)

# E. benchmarks
title('E. Python and Go benchmarks (timings, expected to differ)')
s = load('d', 'bench_block.json')
if s:
    a = load('d', 'bench_block.json', True)
    row('INFO', 'SHAKE256 192->224 octets (same blocks), us', s['increase_192_to_224'],
        a['increase_192_to_224'])
    row('INFO', 'SHAKE256 272->273 octets (one more block), us', s['increase_272_to_273'],
        a['increase_272_to_273'])
    same('block pattern: an extra block costs far more (>= 5x)',
         s['increase_272_to_273'] >= 5 * max(s['increase_192_to_224'], 1e-9),
         a['increase_272_to_273'] >= 5 * max(a['increase_192_to_224'], 1e-9))
s = load('d', 'bench_fathq.json')
if s:
    a = load('d', 'bench_fathq.json', True)
    for k, v in s['us_per_handshake'].items():
        row('INFO', 'Python %s, us/handshake' % k, v, a['us_per_handshake'].get(k))
    m, ma = s['us_per_handshake'], a['us_per_handshake']
    same('pattern: FATH-Q < RFC 8937 HKDF per session',
         m['fathq'] < m['rfc8937_hkdf_per_session'], ma['fathq'] < ma['rfc8937_hkdf_per_session'])
s = load('d', 'bench_go_stats.json')
if s:
    a = {r['name']: r for r in load('d', 'bench_go_stats.json', True)['modes']}
    for r in s['modes']:
        if 'median_diff_us' in r:
            row('INFO', 'Go %s diff vs xof_merged, us' % r['name'],
                '%+.4f ci95 %s' % (r['median_diff_us'], r['ci95']),
                '%+.4f ci95 %s' % (a[r['name']]['median_diff_us'], a[r['name']]['ci95']))
    f = {r['name']: r for r in s['modes']}['fathq']
    same('Go: FATH-Q vs RFC 8937 xof_merged within 0.02 us',
         abs(f['median_diff_us']) < 0.02, abs(a['fathq']['median_diff_us']) < 0.02)
for name in ('bench_durable.json', 'bench_v3.json'):
    s = load('d', name)
    if s:
        a = load('d', name, True)
        for k, v in s['us_per_handshake'].items():
            row('INFO', '%s %s, us' % (name[:-5], k), v, a['us_per_handshake'].get(k))

# F. Go TLS
title('F. Real TLS 1.3 harness (Go)')
s = load('t', 'attack_summary.json')
if s:
    a = load('t', 'attack_summary.json', True)
    for b in ('bits16', 'bits20', 'bits24'):
        if b in s:
            same('RFC 8937 %s: handshakes opened / tried' % b,
                 '%d/%d' % (s[b]['confirmed'], s[b]['runs']),
                 '%d/%d' % (a[b]['confirmed'], a[b]['runs']))
            row('INFO', 'RFC 8937 %s: median guesses' % b, s[b]['guesses_median'], a[b]['guesses_median'])
for name, key in (('atk_rfc8937_16_noshor.json', 'handshake_traffic_secret_matches_keylog'),
                  ('atk_honest.json', 'handshake_traffic_secret_matches_keylog'),
                  ('atk_fathq_16_nosecret.json', 'handshake_traffic_secret_matches_keylog'),
                  ('atk_fathq_16_nosecret.json', 'attacker_cannot_evaluate_hedge'),
                  ('atk_fathq_16_poscontrol.json', 'handshake_traffic_secret_matches_keylog')):
    s = load('t', name)
    if s:
        same('%s %s' % (name[:-5], key), s[key], load('t', name, True)[key])
for pattern in ('fwd_static_*.json', 'fwd_qsh_*.json', 'fwd_fathq_*.json',
                'forward_fathq_poscontrol_*.json'):
    fs = sorted(glob.glob(os.path.join(MINE['t'], pattern)))
    fa = sorted(glob.glob(os.path.join(REF['t'], pattern)))
    if fs:
        r = [json.load(open(f))['past_session_recovered'] for f in fs]
        ra = [json.load(open(f))['past_session_recovered'] for f in fa]
        same('%s: past session opened' % pattern.replace('_*.json', ''),
             '%d of %d' % (sum(r), len(r)), '%d of %d' % (sum(ra), len(ra)))
s = load('t', 'bench_handshake_fathq.json')
if s:
    a = {r['variant']: r for r in load('t', 'bench_handshake_fathq.json', True)['rows']}
    d = {r['variant']: r for r in s['rows']}
    for v, r in d.items():
        if v != 'honest':
            row('INFO', 'handshake %s: median diff vs honest, ms' % v,
                '%+.3f' % r['paired_median_diff_ms'], '%+.3f' % a[v]['paired_median_diff_ms'])
    same('pattern: FATH-Q volatile cheaper than RFC 8937 cached',
         d['fathq_volatile']['paired_median_diff_ms'] < d['rfc8937_cached']['paired_median_diff_ms'],
         a['fathq_volatile']['paired_median_diff_ms'] < a['rfc8937_cached']['paired_median_diff_ms'])

print('\nSummary: SAME %(SAME)d | DIFF %(DIFF)d | CHECK %(CHECK)d | INFO %(INFO)d' % count)
if count['DIFF']:
    print('There is a DIFF: check the rows marked DIFF against the files in reference/.')

"""Check sts.py against the worked examples in NIST SP 800-22 Rev 1a.

The DFT example (2.6) does not reproduce from the document's own numbers and is
reported separately; DFT is covered by calibrate_sts.py.
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import numpy as np        # noqa: E402
import sts                # noqa: E402


def bits(s):
    s = s.replace(' ', '')
    return np.frombuffer(s.encode(), dtype=np.uint8) - 48


def e_bits(n=10 ** 6):
    """First n bits of the binary expansion of e, integer part '10' included."""
    g = n + 64
    s, t, k = 0, 1 << g, 0
    while t:
        s += t
        k += 1
        t //= k
    b = bin(s)[2:2 + n]
    return np.frombuffer(b.encode(), dtype=np.uint8) - 48


PI100 = ('11001001000011111101101010100010001000010110100011'
         '00001000110100110001001100011001100010100010111000')
LR128 = ('11001100000101010110110001001100111000000000001001'
         '00110101010001000100111101011010000000110101111100'
         '1100111001101101100010110010')


def main():
    E = e_bits()
    cases = [
        # (section, test, document value, function)
        ('2.1.4', 'Frequency, n=10', [0.527089], lambda: [sts.monobit(bits('1011010101'))]),
        ('2.1.8', 'Frequency, n=100', [0.109599], lambda: [sts.monobit(bits(PI100))]),
        ('data.e', 'Frequency, e 10^6 bits', [0.953749], lambda: [sts.monobit(E)]),
        ('2.2.4', 'BlockFrequency, M=3', [0.801252],
         lambda: [sts.block_frequency(bits('0110011010'), 3)]),
        ('2.2.8', 'BlockFrequency, M=10', [0.706438], lambda: [sts.block_frequency(bits(PI100), 10)]),
        ('2.3.4', 'Runs, n=10', [0.147232], lambda: [sts.runs(bits('1001101011'))]),
        ('2.3.8', 'Runs, n=100', [0.500798], lambda: [sts.runs(bits(PI100))]),
        ('2.4.4', 'LongestRun, M=8, n=128', [0.180598], lambda: [sts.longest_run(bits(LR128))]),
        ('2.5.8', 'Rank 32x32, e 10^5 bits', [0.532069], lambda: [sts.rank_test(E[:100000])]),
        ('2.7.4', 'NonOverlappingTemplate, B=001, N=2', [0.344154],
         lambda: [sts.non_overlapping_template(bits('10100100101110010110'), (0, 0, 1), N=2)]),
        ('2.11.6', 'Serial, m=3, n=10', [0.808792, 0.670320],
         lambda: list(sts.serial(bits('0011011101'), m=3))),
        ('2.11.8', 'Serial, m=2, e 10^6 bits', [0.843764, 0.561915], lambda: list(sts.serial(E, m=2))),
        ('2.12.4', 'ApproxEntropy, m=3, n=10', [0.261961],
         lambda: [sts.approx_entropy(bits('0100110101'), 3)]),
        ('2.12.8', 'ApproxEntropy, m=2, n=100', [0.235301], lambda: [sts.approx_entropy(bits(PI100), 2)]),
        ('2.13.4', 'Cusum forward, n=10', [0.411659], lambda: [sts.cusum(bits('1011010111'), 0)]),
        ('2.13.8', 'Cusum forward, n=100', [0.219194], lambda: [sts.cusum(bits(PI100), 0)]),
        ('2.13.8', 'Cusum backward, n=100', [0.114866], lambda: [sts.cusum(bits(PI100), 1)]),
    ]
    not_reproduced = [
        ('2.6.4', 'DFT, n=10', [0.029523], lambda: [sts.dft(bits('1001010011'))]),
        ('2.6.8', 'DFT, n=100', [0.168669], lambda: [sts.dft(bits(PI100))]),
    ]
    out, matched = [], 0
    print('%-7s %-38s %-22s %-22s %s' % ('section', 'test', 'document', 'sts.py', ''))
    for sec, test, doc, f in cases + not_reproduced:
        ours = [round(float(x), 6) for x in f()]
        ok = all(abs(a - b) <= 1.5e-6 for a, b in zip(ours, doc))
        expected = (sec, test, doc, f) in cases
        if expected:
            matched += ok
            mark = 'MATCH' if ok else 'DIFFERS'
        else:
            mark = 'match' if ok else 'does not reproduce (see note)'
        print('%-7s %-38s %-22s %-22s %s' % (sec, test, doc, ours, mark))
        out.append({'section': sec, 'test': test, 'document': doc, 'sts_py': ours,
                    'match': ok, 'expected_to_match': expected})
    p = os.path.join(HERE, 'results', 'validate_sts.json')
    os.makedirs(os.path.dirname(p), exist_ok=True)
    json.dump({'cases': out, 'matched': matched, 'of': len(cases)}, open(p, 'w'),
              indent=1, ensure_ascii=False)
    print('\nwritten:', p)
    print('examples that match: %d of %d' % (matched, len(cases)))
    return matched == len(cases)


if __name__ == '__main__':
    sys.exit(0 if main() else 1)

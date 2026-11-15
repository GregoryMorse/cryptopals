"""Recompute cached RC4 histogram arithmetic with only Python's standard library.

No cipher, key generator, host runner, credentials or external service is used.
The saved observations support H_RC4; they do not prove a population law.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
TARGET = 'outputs/research/mathematics/rc4-scope-cached-arithmetic.json'
REFERENCE = 'data/rc4_reference_z16_z32.tsv'
QUALIFIED = 'data/rc4_qualified_56/'
EMPIRICAL = 'data/rc4_empirical_2p39/'


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def log_weight(count):
    u, d = count - 2**37, count + 2**37
    numerator = 2 * sum((45045 // (2 * i + 1)) * u**(2*i+1) * d**(14-2*i) for i in range(8))
    return (numerator * 2**96) // (45045 * d**15)


def moment_weight(a, b):
    numerator = 2**64 * (a-b) * (a+3*b)
    denominator = 4*b*(a+b)
    assert denominator > 0
    return -(-numerator // denominator)


def row_guard(reference, counts, n, position, empirical):
    assert len(counts) == 256 and all(isinstance(value, int) and value >= 0 for value in counts)
    assert sum(counts) == n
    minimum_first_slack, minimum_second_slack = None, None
    for shift in range(1, 256):
        weights = [moment_weight(reference[k ^ shift], reference[k]) for k in range(256)]
        first = sum(value * weight for value, weight in zip(counts, weights, strict=True))
        second = sum(value * weight**2 for value, weight in zip(counts, weights, strict=True))
        if empirical:
            first_limit = (-(3*2**42+2**41) if position == 0 else -(2**43+3*2**38))*n
            second_limit = (7*2**(107-position)-2**101)*n
        else:
            first_limit = (-(2**43) if position == 0 else -3*2**41)*n
            second_limit = 15*2**(106-position)*n
        assert first <= first_limit and second <= second_limit, (position, shift)
        minimum_first_slack = min(minimum_first_slack, first_limit-first) if minimum_first_slack is not None else first_limit-first
        minimum_second_slack = min(minimum_second_slack, second_limit-second) if minimum_second_slack is not None else second_limit-second
    return dict(position=16 if position == 0 else 32, shifts=255, firstAndSecondGuardsPassed=True,
        minimumFirstIntegerSlack=minimum_first_slack, minimumSecondIntegerSlack=minimum_second_slack)


def calculate():
    pins = {REFERENCE: digest(REFERENCE), QUALIFIED + 'manifest.json': digest(QUALIFIED + 'manifest.json')}
    manifest = read(QUALIFIED + 'manifest.json')
    assert pins[REFERENCE] == manifest['referenceSha256']
    for file, expected in manifest['files'].items():
        path = QUALIFIED + file
        assert digest(path) == expected, path
        pins[path] = expected
    reference = [[None]*256, [None]*256]
    seen = set()
    for line in (ROOT / REFERENCE).read_text(encoding='utf8').splitlines():
        if line.startswith('#'):
            continue
        position, value, count = map(int, line.split())
        assert position in (15, 31) and 0 <= value < 256 and count > 0
        assert (position, value) not in seen
        seen.add((position, value))
        reference[0 if position == 15 else 1][value] = count
    assert len(seen) == 512 and all(sum(row) == 2**45 for row in reference)
    observations = []
    for folder, samples, empirical in [(QUALIFIED, 100*2**29, False), (EMPIRICAL, 2**39, True)]:
        checkpoint = folder + f'total-calibration-{samples}.json'
        result_path = folder + f'total-calibration-{samples}-result.json'
        data, result = read(checkpoint), read(result_path)
        pins.update({checkpoint: digest(checkpoint), result_path: digest(result_path)})
        assert result['checkpointSha256'] == pins[checkpoint]
        assert data['Completed'] == data['Samples'] == result['sampleQueries'] == samples
        assert data['ReferenceSha256'] == result['referenceSha256'] == pins[REFERENCE]
        assert result['populationHypothesisProved'] is False and result['unconditionalFailureBoundCertified'] is False
        if empirical:
            assert data['EmpiricalInteriorProtocol'] == '2026-10-17-fixed-2p39-v1'
            assert result['empiricalInteriorProtocolPredeclared'] and result['empiricalInteriorSampleBudgetMet']
        rows = [row_guard(reference[i], data[key], samples, i, empirical) for i, key in enumerate(['Z16', 'Z32'])]
        observations.append(dict(kind='independent-empirical' if empirical else 'operational-calibration',
            samples=samples, rows=rows, populationHypothesisProved=False,
            entropyOrIndependenceProvedByHistogram=False))
    attack_path, = [QUALIFIED + key for key in manifest['files'] if key.startswith('reference-qualified') and not key.endswith('-result.json')]
    result_path = attack_path[:-5] + '-result.json'
    attack, result = read(attack_path), read(result_path)
    n = 1016985400
    assert attack['SamplesPerAlignment'] == result['sampleCountPerAlignment'] == n
    assert attack['Completed'] == [n]*16 and attack['CookieLength'] == 30
    assert len(attack['Z16']) == 16 and len(attack['Z32']) == 14
    assert result['checkpointSha256'] == pins[attack_path]
    calibration_result = QUALIFIED + f'total-calibration-{100*2**29}-result.json'
    assert result['calibrationResultSha256'] == pins[calibration_result]
    candidate, margins = [], []
    for position in range(30):
        reference_row = reference[0 if position < 16 else 1]
        histogram = attack['Z16'][position] if position < 16 else attack['Z32'][position-16]
        assert len(histogram) == 256 and all(isinstance(value,int) and value >= 0 for value in histogram)
        assert sum(histogram) == n
        weights = [log_weight(count) for count in reference_row]
        scores = [sum(histogram[value ^ plaintext] * weights[value] for value in range(256)) for plaintext in range(256)]
        winner = max(range(256), key=scores.__getitem__)
        margin = scores[winner] - max(scores[other] for other in range(256) if other != winner)
        assert margin > 2*n*8193
        candidate.append(winner)
        margins.append(str(margin))
    candidate = bytes(candidate).hex()
    assert candidate == manifest['candidateHex'] == result['candidateHex'] == result['releasedCandidateHex']
    assert margins == result['margins'] and 2*n*8193 == int(result['hostMarginThreshold'])
    assert 100*2**29+16*n == 69958857600 < 2**63
    assert manifest['attackQueries'] == 16*n and manifest['certifiedByteMargins'] == 30
    assert manifest['populationHypothesisProved'] is False and manifest['unconditionalFailureBoundCertified'] is False
    return dict(passed=True, pureMathematicsOnly=True, dataSha256=pins,
        arithmeticCheckerSha256=digest('outputs/research/mathematics/check_rc4_scope_cached_arithmetic.py'),
        referenceSamplesPerRow=2**45, observedGuards=observations,
        attackQueries=16*n, certifiedMargins=30, candidateHex=candidate, minimumMargin=min(map(int,margins)),
        operationalTotalQueries=69958857600, newQueries=0, hostOrCipherCodeImported=False,
        populationHypothesisProved=False, actualKeyspaceEnumerated=False,
        conditionalTotalFailureBound='3*2^-130 < 2^-128',
        independentValidationRejectionBound=None,
        scope='Exact arithmetic of cached observations; no entropy, independence, population or unconditional recovery proof.')


if __name__ == '__main__':
    assert sys.argv[1:] in (['write'], ['verify'])
    report = calculate()
    if sys.argv[1] == 'write':
        (ROOT / TARGET).write_text(json.dumps(report, indent=2) + '\n', encoding='utf8')
    else:
        assert read(TARGET) == report
    print(json.dumps({key:report[key] for key in ['passed','certifiedMargins','newQueries','populationHypothesisProved','operationalTotalQueries']}))

"""Accept 39-40 and join the unchanged 33-38 mathematical rows."""
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/challenge-finish-f05.json'
JOIN = 'docs/benchmarks/challenge-prefix-33-40.json'
PROOF = 'docs/benchmarks/challenge-set5-rsa-entry-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish', 'verify']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def accept(path, receipt):
    if mode == 'finish':
        assert not (ROOT / path).exists(), 'Accepted component is immutable'
        (ROOT / path).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(path)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved, path


state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None and state.get('liveOwnedSourceBuild') is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
for helper in ['checkpoint_challenge_rsa_entry.py', 'checkpoint_challenge_finish_f03.py', 'checkpoint_challenge_finish_f04.py']:
    result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + helper)), 'verify'],
                            cwd=ROOT, capture_output=True, text=True, encoding='utf8')
    assert result.returncode == 0, result.stdout + result.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeF05Sources']
domains = [
    ['Certified-input alternative: distinct primes, message integer below p*q, public exponent coprime to (p-1)(q-1); native APIs additionally require their valid exponent and recorded byte-width guards.',
     'Fresh-key alternative: default 2048-bit e=3, measurable independent uniform Fin-256 source bytes, explicit PublishedThetaBound, at least 2^34 source-interpreter steps, message integer below 2^2047 and native recorded width at most 256 bytes.',
     'The prime-distribution estimate and ideal source law remain visible hypotheses. This is not a physical OS-availability or arbitrary-size/exponent generator guarantee.'],
    ['Three nontrivial pairwise-coprime public moduli, the same message integer below each modulus, and consistent recorded byte widths.',
     'The client receives only public moduli/ciphertexts/widths; it computes reduced CRT and actual Newton root, checks the cube and restores bytes.',
     'Admitted moduli and native input guards; no uncharged independent three-key generation or shared-prime probability claim.'],
]
endpoints = [
    ['Cryptopals.RSAEntry.from_primes_complete', 'Cryptopals.RSAEntry.bad_key_guard_rejected',
     'Cryptopals.RSAEntry.positive_reduction_exact', 'Cryptopals.RSAEntry.positive_reduction_bounds',
     'Cryptopals.RSAEntry.private_transform_exact', 'Cryptopals.RSAEntry.computed_roundtrip',
     'Cryptopals.RSAEntry.fixed_bytes_decode', 'Cryptopals.RSAEntry.complete_byte_roundtrip',
     'Cryptopals.RSAEntry.no_bad_39_det', 'Cryptopals.Rsa39SourceGuarantee.candidate_source_quarter',
     'Cryptopals.Rsa39SourceGuarantee.wrong_or_no_key_probability',
     'Cryptopals.RSAProbabilityEntry.whole_failure_eq_wrong_or_no_key',
     'Cryptopals.RSAProbabilityEntry.whole_39_allocation', 'Cryptopals.RSAProbabilityEntry.whole_39_engineering'],
    ['Cryptopals.RSABroadcast.message_cube_bounded', 'Cryptopals.RSABroadcast.official_reduction_erratum',
     'Cryptopals.RSAEntry.broadcast_complete', 'Cryptopals.RSAEntry.broadcast_returned_cube',
     'Cryptopals.RSAEntry.newton_finite_rounds', 'Cryptopals.RSAEntry.broadcast_bytes_complete',
     'Cryptopals.RSAEntry.broadcast_width_rejected', 'Cryptopals.RSAEntry.no_bad_40'],
]
native, rows, probabilities = {}, [], []
for index, challenge in enumerate([39, 40]):
    pyp, csp = f'Python/Set5/Solution5_{challenge}.py', f'CSharp/Set5/Solution5_{challenge}.cs'
    for path, names, pattern in [(pyp, ['solve_manual', 'solve'], r'^\s*def '),
                                 (csp, ['SolveManual', 'Solve'], r'\b')]:
        assert path not in state['protectedSourceSha256']
        native[path] = digest(path)
        for name in names:
            assert re.search(pattern + re.escape(name) + r'\s*\(', (ROOT / path).read_text(encoding='utf8'), re.M)
    assert set(endpoints[index]) <= set(proof['theoremNames'])
    event = 'Cryptopals.RSAProbabilityEntry.wholeFailure' if challenge == 39 else 'Cryptopals.RSAEntry.Bad40'
    empty = None if challenge == 39 else 'Cryptopals.RSAEntry.no_bad_40'
    row = dict(challenge=challenge, mathematicalDispositionAccepted=True,
        status='general-manual-mathematics-proved-on-displayed-domain',
        claim=('Complete manual key/message/width readout; fresh default key wrong-or-none probability below 2^-128 under the explicit source and prime-distribution premises.' if challenge == 39 else
               'Complete public-input reduced-CRT and actual Newton broadcast reconstruction, exact byte readout and finite root work.'),
        domain=domains[index], researchPaperIds=['P9' if challenge == 39 else 'P10'], specificationIds=[],
        manualRoutes=dict(Python=dict(path=pyp, entry='solve_manual'), CSharp=dict(path=csp, entry='SolveManual')),
        referenceRoutes=dict(Python=dict(path=pyp, entry='solve'), CSharp=dict(path=csp, entry='Solve')),
        challengeBinding=dict(Python=pyp, CSharp=csp), exactTheoremNames=endpoints[index],
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event,
        emptyWholeBadEventTheorem=empty,
        nativeEvidence='Source route signatures and hashes only; no protocol execution or AST/compiler refinement.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
    if challenge == 39:
        row.update(wholeFailureAllocationTheorem='Cryptopals.RSAProbabilityEntry.whole_39_allocation',
            deterministicAlternativeWholeBadEvent='Cryptopals.RSAEntry.Bad39Det',
            deterministicAlternativeEmptyTheorem='Cryptopals.RSAEntry.no_bad_39_det')
    rows.append(row)
    parts = [dict(event=label, numerator=1, denominator=2**exponent) for label, exponent in
             [('accepted-composite-and-rechecks', 134), ('sampler-abort', 222), ('prime-search-cap', 183), ('bad-pair-history', 160)]]
    total = sum((Fraction(p['numerator'], p['denominator']) for p in parts), Fraction()) if challenge == 39 else Fraction()
    probability = dict(challenge=challenge,
        status='whole-measure-bound-proved-under-explicit-laws' if challenge == 39 else 'empty-whole-event-proved-on-displayed-domain',
        algorithmRandomized=challenge == 39, environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty,
        applicableEvents=dict(wrong='included in the complete event; invalid key/message or incorrect reconstructed byte output',
            no_answer='included: no key or no complete readout; empty on the displayed deterministic reconstruction domain',
            true_candidate_rejection='included in source abort/search/pair caps for fresh keys; no rejection on the admitted deterministic domain',
            calibration_rejection='not applicable: no calibration stage',
            exhaustion='all bounded-source aborts included; complete arithmetic/root loop has a proved finite cap',
            fallback_failure='not applicable: no extra randomized fallback stage'),
        domain=domains[index], samplingLaw=('Measurable IID uniform Fin-256 bytes, explicit PublishedThetaBound and default finite source configuration.' if challenge == 39 else
            'Any probability law supported on the stated deterministic CRT/range domain.'),
        wholeFailureBound=dict(numerator=total.numerator, denominator=total.denominator),
        engineeringTarget=dict(numerator=1, denominator=2**128), boundCoversWrongAndAbsentOutputs=True,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
    if challenge == 39:
        probability.update(boundKind='measure-bound', wholeAllocationTheorem=row['wholeFailureAllocationTheorem'],
            measureProbabilityLawRequired=True, samplerRejectionIncluded=True,
            calibrationStagePresent=False, extraFallbackStagePresent=False, allocationComponents=parts,
            publishedThetaEstimateExplicitPremise=True)
    probabilities.append(probability)
for path in ['Python/Set5/arithmetic.py', 'CSharp/Set5/Arithmetic.cs']:
    native[path] = digest(path)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[39, 40], mathematicalRows=rows,
    probabilityRows=probabilities, completeF05MathematicalDispositions=True, completeF05Sources=True,
    nextChallenge=41, completeR104e2=False, completeMathematics=False, completeGoal=False,
    acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)}, sourceSha256=proof['sourceSha256'],
    nativeRouteSourceSha256=native,
    retainedEvidenceSha256={p: digest(p) for p in [BASE + 'checkpoint_challenge_finish_f05.py', 'docs/CHALLENGE_SET5_RSA_MATHEMATICS.md']},
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'])
accept(TARGET, receipt)
components = ['docs/benchmarks/challenge-finish-f03.json', 'docs/benchmarks/challenge-finish-f04.json', TARGET]
joined = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=list(range(33, 41)),
    mathematicalRows=[], probabilityRows=[], acceptedSourceNameReceiptSha256={}, sourceSha256={},
    nativeRouteSourceSha256={}, retainedEvidenceSha256={},
    componentReceiptSha256={p: digest(p) for p in components}, completeFifthEightMathematicalDispositions=True,
    completeR104e2=False, completeMathematics=False, completeGoal=False, nextChallenge=41,
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'])
for path in components:
    component = read(path)
    joined['mathematicalRows'].extend(component['mathematicalRows'])
    joined['probabilityRows'].extend(component['probabilityRows'])
    for key in ['acceptedSourceNameReceiptSha256', 'sourceSha256', 'nativeRouteSourceSha256', 'retainedEvidenceSha256']:
        for source, expected in component[key].items():
            assert source not in joined[key] or joined[key][source] == expected
            joined[key][source] = expected
assert [r['challenge'] for r in joined['mathematicalRows']] == list(range(33, 41))
accept(JOIN, joined)
print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedNewRows=2, joinedRows=8, nextChallenge=41)))

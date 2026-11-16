"""Accept the three exact domain-qualified 33-35 mathematical dispositions."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/challenge-finish-f03.json'
PROOF = 'docs/benchmarks/challenge-set5-group-entry-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish', 'verify']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + 'checkpoint_challenge_group_entry.py')), 'verify'],
                        cwd=ROOT, capture_output=True, text=True, encoding='utf8')
assert result.returncode == 0, result.stdout + result.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeG33']
rows, probabilities, native = [], [], {}
claims = [
    'The actual counted halving algorithm returns the manual modular powers; complete public/shared-value construction agrees and its four-power multiplication count is logarithmically bounded.',
    'Positive-exponent injected-modulus values give both participants the known zero secret and every deterministic derivation; strict validation rejects the injected value and all work is finite.',
    'The zero/one/minus-one generator families have exact complete at-most-two candidate sets; matching negotiated-generator public observations yield an exact compatible readout, including zero exponents and every parity. One-sided negotiation retains its complete candidate claim.',
]
domains = [
    ['Positive modulus, nonnegative integer generator and natural exponents; no primality, generator-order or exponent-distribution assumption is needed for agreement.', 'Operation count is modular multiplications; arbitrary-size integer bit cost and native/runtime interpretation remain separate.'],
    ['Both private exponents are positive; the zero-exponent boundary is proved and excluded from the zero-secret claim.', 'The derived key is any deterministic mathematical function of the common secret; native byte/packet interpretation is not claimed verified by this component.'],
    ['Modulus greater than two and generator congruent to zero, one or minus one; arbitrary natural exponents, including zero.', 'Exact single-value public readout requires both observations to correspond to the same negotiated generator. One-sided negotiation instead has the complete at-most-two candidate set and the separately proved forced-public-one leg.', 'No unique plaintext/key is inferred merely from passing padding; concrete packet/verification meaning remains an explicit native handoff.'],
]
endpoints = [
    ['Cryptopals.ModularArithmetic.powMod_eq', 'Cryptopals.GroupEntry.counted_value', 'Cryptopals.GroupEntry.positive_rounds', 'Cryptopals.GroupEntry.multiplication_cap', 'Cryptopals.GroupEntry.exchange_agrees', 'Cryptopals.GroupEntry.derived_outputs_agree', 'Cryptopals.GroupEntry.exchange_work_cap', 'Cryptopals.GroupFailureLedger.counted_exchange_values'],
    ['Cryptopals.PublicKeyMITM.injected_modulus_secret', 'Cryptopals.PublicKeyMITM.validation_rejects_modulus', 'Cryptopals.GroupFailureLedger.injected_derived_pair', 'Cryptopals.GroupFailureLedger.injected_zero_exponent_boundary'],
    ['Cryptopals.GroupEntry.candidates_exact', 'Cryptopals.GroupEntry.candidate_count', 'Cryptopals.GroupEntry.public_readout_complete', 'Cryptopals.GroupEntry.public_readout_sound', 'Cryptopals.GroupEntry.unsupported_rejected', 'Cryptopals.GroupEntry.malformed_public_rejected', 'Cryptopals.GroupEntry.recovered_value_bounded', 'Cryptopals.GroupEntry.public_derived_value', 'Cryptopals.GroupFailureLedger.one_sided_complete_candidates', 'Cryptopals.GroupFailureLedger.forced_one_derived'],
]
bindings = [
    ('Python/Set5/arithmetic.py', 'modexp', 'CSharp/Set5/Arithmetic.cs', 'ModExp', 'shared_secret', 'SharedSecret'),
    ('Python/Set5/Solution5_34.py', 'fixture_exchange', 'CSharp/Set5/Solution5_34.cs', 'FixtureExchange', 'solve', 'Solve'),
    ('Python/Set5/Solution5_35.py', 'solve_manual', 'CSharp/Set5/Solution5_35.cs', 'SolveManual', 'solve', 'Solve'),
]
for index, i in enumerate(range(33, 36)):
    pym, pyentry, csm, csentry, pyref, csref = bindings[index]
    pyp, csp = f'Python/Set5/Solution5_{i}.py', f'CSharp/Set5/Solution5_{i}.cs'
    for path in [pym, csm, pyp, csp]:
        assert path not in state['protectedSourceSha256']
        native[path] = digest(path)
    for path, name, pattern in [(pym, pyentry, r'^\s*def '), (pyp, pyref, r'^\s*def '),
                                (csm, csentry, r'\b'), (csp, csref, r'\b')]:
        assert re.search(pattern + re.escape(name) + r'\s*\(', (ROOT / path).read_text(encoding='utf8'), re.M), name
    empty = f'Cryptopals.GroupFailureLedger.no_bad_{i}'
    names = endpoints[index] + [empty]
    assert set(names) <= set(proof['theoremNames'])
    event = f'Cryptopals.GroupFailureLedger.Bad{i}'
    rows.append(dict(challenge=i, mathematicalDispositionAccepted=True, status='general-manual-mathematics-proved-on-displayed-domain',
        claim=claims[index], domain=domains[index], researchPaperIds=['P6'], specificationIds=[],
        manualRoutes=dict(Python=dict(path=pym, entry=pyentry), CSharp=dict(path=csm, entry=csentry)),
        referenceRoutes=dict(Python=dict(path=pyp, entry=pyref), CSharp=dict(path=csp, entry=csref)),
        challengeBinding=dict(Python=pyp, CSharp=csp), exactTheoremNames=names,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event, emptyWholeBadEventTheorem=empty,
        nativeEvidence='Source route headers and hashes only; no native protocol import, execution or AST/compiler refinement.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False))
    probabilities.append(dict(challenge=i, status='empty-whole-event-proved-on-displayed-domain', algorithmRandomized=False,
        environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty,
        applicableEvents=dict(wrong='empty for the complete mathematical result/candidate claim on the displayed domain',
            no_answer='empty where exact readout is claimed; unsupported inputs are outside that admission and rejected explicitly',
            true_candidate_rejection='empty: the complete candidate set and admitted readout retain every compatible case',
            calibration_rejection='not applicable: no calibration', exhaustion='empty: finite arithmetic and at-most-two candidate construction',
            fallback_failure='not applicable: no randomized fallback'),
        domain=domains[index], samplingLaw='any probability law supported on the stated algebraic domain; no exponent independence or uniformity required',
        wholeFailureBound=dict(numerator=0, denominator=1), engineeringTarget=dict(numerator=1, denominator=2**128),
        boundCoversWrongAndAbsentOutputs=True, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
        nativeRuntimeOrPhysicalFailureProbabilityClaimed=False))
rows[1]['manualRouteOptions'] = dict(Python=dict(manual=True, relay='PublicKeyMitm(manual=True)'), CSharp=dict(manual=True, relay='PublicKeyMitm(manual: true)'))
rows[2]['singleValueOneSidedRecoveryClaimed'] = False
rows[2]['nativeAmbiguousKeySelectionRequiresSeparateObservationMeaning'] = True
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[33, 34, 35], mathematicalRows=rows, probabilityRows=probabilities,
    completeF03MathematicalDispositions=True, completeG33=True, nextChallenge=36, completeR104e2=False,
    completeMathematics=False, completeGoal=False, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
    sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256=native,
    retainedEvidenceSha256={p: digest(p) for p in [BASE + 'checkpoint_challenge_finish_f03.py', 'docs/CHALLENGE_SET5_GROUP_MATHEMATICS.md']},
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'])
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted component is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedRows=3, emptyWholeEvents=3, nextChallenge=36)))

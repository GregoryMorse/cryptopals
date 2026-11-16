"""Accept the complete public-input challenge 46 mathematical disposition."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
PROOF = 'docs/benchmarks/challenge-set6-parity-entry-math-proofs.json'
TARGET = 'docs/benchmarks/challenge-prefix-46-46.json'
mode = sys.argv[1]
assert mode in ['finish', 'verify']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None and state.get('liveOwnedSourceBuild') is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
check = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + 'checkpoint_challenge_parity_entry.py')), 'verify'],
                       cwd=ROOT, capture_output=True, text=True, encoding='utf8')
assert check.returncode == 0, check.stdout + check.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeParity46Sources']
domain = [
    'Distinct admitted primes, odd product modulus, public exponent coprime to the totient and message integer in 0..modulus-1.',
    'The public-input client receives only modulus/exponent/ciphertext and a correct Boolean RSA parity oracle. Hidden plaintext/private key occur only in correctness statements.',
    'Exactly modulus.size+1 calls derive the ceiling readout and pass public re-encryption; no successful candidate or interval membership is supplied to the client.',
    'Optional exact byte recovery requires the original width as metadata. Unknown leading zeros, native byte-format/runtime interpretation and independent fresh-key generation are not silently covered.',
]
names = ['Cryptopals.ParityReadoutEntry.' + n for n in ['exact_query_count', 'client_matches_exact',
    'ceiling_candidate_bounds', 'model_ceiling_exact', 'complete_readout', 'default_budget_suffices', 'complete_bytes', 'no_bad_46']]
assert set(names) <= set(proof['theoremNames'])
native = {}
for path, entries, pattern in [
    ('Python/Set6/Solution6_46.py', ['recover_plaintext_manual', 'recover_plaintext', 'solve_manual', 'solve'], r'^\s*def '),
    ('CSharp/Set6/Solution6_46.cs', ['RecoverPlaintextManual', 'RecoverPlaintext', 'SolveManual', 'Solve'], r'\b'),
]:
    assert path not in state['protectedSourceSha256']
    native[path] = digest(path)
    for entry in entries:
        assert re.search(pattern + re.escape(entry) + r'\s*\(', (ROOT / path).read_text(encoding='utf8'), re.M)
event, empty = 'Cryptopals.ParityReadoutEntry.Bad46', 'Cryptopals.ParityReadoutEntry.no_bad_46'
row = dict(challenge=46, mathematicalDispositionAccepted=True,
    status='general-manual-mathematics-proved-on-displayed-domain',
    claim='Complete callback-driven public-input parity client, derived ceiling readout, public re-encryption guard and exact bit-length query count; known-width bytes round-trip.',
    domain=domain, researchPaperIds=['P9'], specificationIds=[],
    manualRoutes=dict(Python=dict(path='Python/Set6/Solution6_46.py', entry='recover_plaintext_manual'),
                      CSharp=dict(path='CSharp/Set6/Solution6_46.cs', entry='RecoverPlaintextManual')),
    referenceRoutes=dict(Python=dict(path='Python/Set6/Solution6_46.py', entry='recover_plaintext'),
                         CSharp=dict(path='CSharp/Set6/Solution6_46.cs', entry='RecoverPlaintext')),
    challengeBinding=dict(Python='Python/Set6/Solution6_46.py', CSharp='CSharp/Set6/Solution6_46.cs'),
    exactTheoremNames=names, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
    wholeBadEvent=event, emptyWholeBadEventTheorem=empty,
    nativeEvidence='Source binding signatures and hashes only; no native protocol execution or literal AST/compiler refinement.',
    nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
    outsideDomainProbabilityClaimed=False, unknownByteWidthRecoveryClaimed=False, completeWholeChallengeGoal=False)
probability = dict(challenge=46, status='empty-whole-event-proved-on-displayed-domain', algorithmRandomized=False,
    environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty,
    applicableEvents=dict(wrong='empty: actual arithmetic readout and public re-encryption are derived',
        no_answer='empty under the correct-oracle and canonical-input domain',
        true_candidate_rejection='empty: computed ceiling equals the message and passes the public guard',
        calibration_rejection='not applicable: no calibration',
        exhaustion='empty: the exact modulus.size+1-query budget suffices for every admitted input',
        fallback_failure='not applicable: no randomized fallback'), domain=domain,
    samplingLaw='any probability law supported on the displayed algebraic and correct-oracle domain; no independence or transcript distribution is needed',
    wholeFailureBound=dict(numerator=0, denominator=1), engineeringTarget=dict(numerator=1, denominator=2**128),
    boundCoversWrongAndAbsentOutputs=True, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
    nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[46], mathematicalRows=[row], probabilityRows=[probability],
    completeParity46MathematicalDisposition=True, completeF07MathematicalDispositions=False,
    nextChallenge=47, completeR104e2=False, completeMathematics=False, completeGoal=False,
    acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)}, sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256=native,
    retainedEvidenceSha256={p: digest(p) for p in [BASE + 'checkpoint_challenge_parity46.py', 'docs/CHALLENGE_SET6_PARITY_MATHEMATICS.md']},
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'])
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted component is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedRows=1, nextChallenge=47, completeF07=False)))

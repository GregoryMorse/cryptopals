"""Accept the three exact domain-qualified 36-38 mathematical dispositions."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/challenge-finish-f04.json'
PROOF = 'docs/benchmarks/challenge-set5-srp-entry-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish', 'verify']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + 'checkpoint_challenge_srp_entry.py')), 'verify'],
                        cwd=ROOT, capture_output=True, text=True, encoding='utf8')
assert result.returncode == 0, result.stdout + result.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeF04Sources']
rows, probabilities, native = [], [], {}
claims = [
    'The complete constructed manual SHA-256/HMAC proof bytes agree, the first proof is accepted, attempts are consumed and replay is rejected; integer encoding round-trips.',
    'Every public multiple of the modulus gives the known zero secret and actual manual proof bytes for a positive server exponent; strict public-value validation rejects it.',
    'Complete finite dictionary matching returns every supplied transcript-compatible word, includes the supplied true password, and has finite result/work bounds. Unique readout is conditional on visible uniqueness.',
]
domains = [
    ['Positive modulus; honest verifier/public/challenge construction from the stated salt and password bytes.', 'The theorem proves exact constructed transcript and one-use verifier behavior. Independent input-generation/admission or native runtime failure laws are not silently asserted.'],
    ['Positive server exponent and an admitted positive modulus; the supplied public value is a multiple of the modulus.', 'Exact manual SHA-256/HMAC proof construction; native begin/session/validation interpretation remains a release handoff.'],
    ['The true password is in the finite supplied dictionary and the captured proof is the stated client transcript.', 'Return every matching word; equal transcript candidates are retained. Unique head readout additionally requires that every matching supplied word equals the true password.', 'Finite byte inputs and manual hash/encoding constructions; no collision-resistance or arbitrary password-population law is assumed.'],
]
endpoints = [
    ['Cryptopals.SRP.agreement', 'Cryptopals.SRP.concrete_proof_agreement', 'Cryptopals.SRP.decode_encode_integer', 'Cryptopals.SRP.consumes_failed_attempt', 'Cryptopals.SRP.rejects_replay', 'Cryptopals.SrpEntry.honest_proofs_equal', 'Cryptopals.SrpEntry.honest_once_accepted'],
    ['Cryptopals.ZeroKeySRP.multiple_secret_zero', 'Cryptopals.ZeroKeySRP.concrete_password_free_proof', 'Cryptopals.ZeroKeySRP.hardened_rejects_multiples'],
    ['Cryptopals.SrpEntry.concrete_dictionary_iff', 'Cryptopals.SrpEntry.concrete_dictionary_length', 'Cryptopals.SrpEntry.concrete_dictionary_nonempty', 'Cryptopals.SrpEntry.unique_dictionary_readout', 'Cryptopals.SrpEntry.dictionary_word_work', 'Cryptopals.SrpEntry.dictionary_total_work', 'Cryptopals.DictionarySRP.concrete_password_found', 'Cryptopals.DictionarySRP.concrete_returned_matches', 'Cryptopals.DictionarySRP.collisions_retained'],
]
bindings = [
    ('Python/Set5/Solution5_36.py', 'solve_manual', 'CSharp/Set5/Solution5_36.cs', 'SolveManual', 'solve', 'Solve'),
    ('Python/Set5/Solution5_37.py', 'solve_manual', 'CSharp/Set5/Solution5_37.cs', 'SolveManual', 'solve', 'Solve'),
    ('Python/Set5/Solution5_38.py', 'solve_manual', 'CSharp/Set5/Solution5_38.cs', 'SolveManual', 'solve', 'Solve'),
]
for index, i in enumerate(range(36, 39)):
    pym, pyentry, csm, csentry, pyref, csref = bindings[index]
    pyp, csp = f'Python/Set5/Solution5_{i}.py', f'CSharp/Set5/Solution5_{i}.cs'
    for path in [pym, csm, pyp, csp]:
        assert path not in state['protectedSourceSha256']
        native[path] = digest(path)
    for path, name, pattern in [(pym, pyentry, r'^\s*def '), (pyp, pyref, r'^\s*def '),
                                (csm, csentry, r'\b'), (csp, csref, r'\b')]:
        assert re.search(pattern + re.escape(name) + r'\s*\(', (ROOT / path).read_text(encoding='utf8'), re.M), name
    empty = f'Cryptopals.SrpEntry.no_bad_{i}'
    names = endpoints[index] + [empty]
    assert set(names) <= set(proof['theoremNames'])
    event = f'Cryptopals.SrpEntry.Bad{i}'
    rows.append(dict(challenge=i, mathematicalDispositionAccepted=True, status='general-manual-mathematics-proved-on-displayed-domain',
        claim=claims[index], domain=domains[index], researchPaperIds=['P8'], specificationIds=[],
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
rows[2]['unconditionalSingletonPasswordClaimed'] = False
rows[2]['uniqueReadoutRequiresUniqueTranscriptMatch'] = True
rows[2]['matchingPasswordCollisionsRetained'] = True
for path in ['Python/Set5/arithmetic.py', 'CSharp/Set5/Arithmetic.cs', 'Python/Set5/Solution5_36.py', 'CSharp/Set5/Solution5_36.cs']:
    assert path not in state['protectedSourceSha256']
    native[path] = digest(path)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[36, 37, 38], mathematicalRows=rows, probabilityRows=probabilities,
    completeF04MathematicalDispositions=True, completeF04Sources=True, nextChallenge=39, completeR104e2=False,
    completeMathematics=False, completeGoal=False, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
    sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256=native,
    retainedEvidenceSha256={p: digest(p) for p in [BASE + 'checkpoint_challenge_finish_f04.py', 'docs/CHALLENGE_SET5_SRP_MATHEMATICS.md']},
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'])
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted component is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedRows=3, emptyWholeEvents=3, nextChallenge=39)))

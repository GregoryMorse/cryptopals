"""Accept ordered Set 4 mathematical domains and all eight whole-failure rows."""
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
TARGET = 'docs/benchmarks/challenge-prefix-25-32.json'
PROOF = 'docs/benchmarks/challenge-set4-entry-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish', 'verify']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + 'checkpoint_challenge_set4_entry.py')), 'verify'],
                        cwd=ROOT, capture_output=True, text=True, encoding='utf8')
assert result.returncode == 0, result.stdout + result.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeS4R1']
bindings = [
    ('recover_plaintext_manual', 'recover_plaintext', 'SolveManual', 'Solve'),
    ('forge_admin_manual', 'forge_admin', 'ForgeAdminManual', 'ForgeAdmin'),
    ('recover_key_manual', 'recover_key', 'RecoverKeyManual', 'RecoverKey'),
    ('SecretPrefixMacService.sign_manual', 'SecretPrefixMacService.sign', 'SignManual', 'Sign'),
    ('solve_manual', 'solve', 'SolveManual', 'Solve'),
    ('solve_manual', 'solve', 'SolveManual', 'Solve'),
    ('solve_manual', 'solve', 'SolveManual', 'Solve'),
    ('solve_statistical', 'solve', 'SolveStatistical', 'Solve'),
]
domains = [
    ['Positive public chunk cap, arbitrary byte stream and finite plaintext.', 'The edit callback returns the complete in-bounds replacement ciphertext; the zero-window adapter is derived, not assumed to return plaintext.'],
    ['Known chosen middle at the public byte position; desired length equals known length.', 'Same stream/position; the complete theorem preserves the left and right plaintext.'],
    ['IV equals key; retained final two ciphertext blocks decrypt to a valid padding suffix.', 'The displayed padding-first leak contract is sound and exposes retained non-ASCII plaintext. Success of one of the two observations is derived, not supplied.'],
    ['Finite key/message byte lists and the algorithmic SHA-1 prefix-MAC construction.', 'Standard encoded 64-bit bit length; this is functional hashing/framing, not unforgeability or collision resistance.'],
    ['Public state is the observed manual SHA-1 prefix MAC of the message.', 'Exact Boolean verifier; true key length belongs to the finite guessed range; returned accepted length need not be unique.'],
    ['Public state is the observed manual MD4 prefix MAC of the message.', 'Exact Boolean verifier and true length in the finite range; little-endian framing; empty suffixes and multiple accepted guesses are allowed.'],
    ['Public 20-byte tag length; positive exact prefix-dependent timing increment and arbitrary baseline.', 'Exact verification callback; all candidate scores are cached before ranking.'],
    ['Public 20-byte length; one pass and 1025 paired observations per candidate.', 'Measurable source-word coordinates, joint independence and the exact finite-uniform law stated in whole_failure_at_most_2pow_128.', 'Exact verifier and the accepted virtual timing/noise interpretation; physical HTTP noise and the seeded fixture are not silently asserted to satisfy this law.'],
]
claims = [
    'Complete callback-only chunked recovery returns every plaintext byte; all in-bounds windows and the partial final chunk compose, with a finite ciphertext-length query bound.',
    'A complete same-position transformation returns the desired middle plaintext and preserves both outer plaintext segments.',
    'Two public ciphertext observations suffice for the complete returned key; padding and all required leaked bytes are preserved.',
    'The manual SHA-1 compression/padding construction and secret-prefix MAC satisfy the stated algorithmic framing equations.',
    'Actual public-state SHA-1 payload/tag construction and full finite search return an accepted new message whenever the true key length is in range.',
    'Actual public-state MD4 payload/tag construction and full finite search return an accepted new message whenever the true key length is in range.',
    'A public-length cached-score timing client recovers the complete verified ideal tag, with a 5121-query full-scan bound.',
    'The complete callback-only noisy decision has wrong-or-absent output plus source-sampler rejection probability at most 2^-128 under the explicit finite-word law, with at most 10496001 service queries.',
]
endpoints = [
    ['Cryptopals.StreamEditEntry.complete_chunked_recovery', 'Cryptopals.StreamEditEntry.zeroWindow_model', 'Cryptopals.StreamEditEntry.complete_recovery_queries'],
    ['Cryptopals.StreamEditEntry.complete_same_position_change', 'Cryptopals.CTRBitflip.quoting_removes_metacharacters'],
    ['Cryptopals.IVKeyEntry.complete_two_query_recovery', 'Cryptopals.IVKeyEntry.third_high_bit_forced', 'Cryptopals.IVKeyEntry.original_padding_preserved', 'Cryptopals.IVKeyEntry.first_three_survive_unpadding', 'Cryptopals.IVKeyEntry.at_most_two_queries'],
    ['Cryptopals.MerkleDamgard.padded_length_aligned', 'Cryptopals.MerkleDamgard.padding_starts_with_marker', 'Cryptopals.MerkleDamgard.words_big_endian', 'Cryptopals.SHA1.abc_known_answer'],
    ['Cryptopals.LengthExtensionEntry.sha1_complete', 'Cryptopals.LengthExtensionEntry.sha1_returned_full_result', 'Cryptopals.LengthExtensionEntry.sha1_finite_queries', 'Cryptopals.LengthExtensionEntry.total_continuation_work_cap'],
    ['Cryptopals.LengthExtensionEntry.md4_complete', 'Cryptopals.LengthExtensionEntry.md4_returned_full_result', 'Cryptopals.LengthExtensionEntry.md4_finite_queries', 'Cryptopals.LengthExtensionEntry.total_continuation_work_cap'],
    ['Cryptopals.TimingEntry.ideal_complete', 'Cryptopals.TimingEntry.score_row_lookup', 'Cryptopals.TimingEntry.public_count_agrees_with_ghost', 'Cryptopals.TimingEntry.twenty_byte_scan_queries'],
    ['Cryptopals.TimingProbabilityEntry.client_host_eq_source', 'Cryptopals.TimingProbabilityEntry.client_host_sound', 'Cryptopals.TimingProbabilityEntry.client_good_table_complete', 'Cryptopals.TimingProbabilityEntry.whole_failure_eq_source', 'Cryptopals.TimingProbabilityEntry.whole_failure_at_most_2pow_128', 'Cryptopals.NoisyTimingBudget.source_wide_accepted_bad_score_lt_2pow_129', 'Cryptopals.NoisyTimingBudget.source_wide_operational_failure_lt_2pow_128', 'Cryptopals.TimingEntry.noisy_twenty_byte_queries'],
]
native, mathematics, probability = {}, [], []
for i, (py_manual, py_reference, cs_manual, cs_reference) in enumerate(bindings, 25):
    py_path, cs_path = f'Python/Set4/Solution4_{i}.py', f'CSharp/Set4/Solution4_{i}.cs'
    for path in [py_path, cs_path]:
        assert path not in state['protectedSourceSha256']
        native[path] = digest(path)
    # Inspect route headers only; never import/execute a native challenge.
    py, cs = (ROOT / py_path).read_text(encoding='utf8'), (ROOT / cs_path).read_text(encoding='utf8')
    for name in [py_manual, py_reference]:
        assert re.search(r'^\s*def ' + re.escape(name.split('.')[-1]) + r'\s*\(', py, re.M), name
    for name in [cs_manual, cs_reference]: assert re.search(r'\b' + re.escape(name) + r'\s*\(', cs), name
    event = f'Cryptopals.Set4ChallengeLedger.Bad{i}' if i < 32 else 'Cryptopals.TimingProbabilityEntry.wholeFailure'
    empty = f'Cryptopals.Set4ChallengeLedger.no_bad_{i}' if i < 32 else None
    required = endpoints[i - 25] + ([empty] if empty else [])
    assert set(required) <= set(proof['theoremNames']), set(required) - set(proof['theoremNames'])
    mathematics.append(dict(challenge=i, mathematicalDispositionAccepted=True,
        status='general-manual-mathematics-proved-on-displayed-domain', claim=claims[i - 25], domain=domains[i - 25],
        manualRoutes=dict(Python=dict(path=py_path, entry=py_manual), CSharp=dict(path=cs_path, entry=cs_manual)),
        referenceRoutes=dict(Python=dict(path=py_path, entry=py_reference), CSharp=dict(path=cs_path, entry=cs_reference)),
        researchPaperIds=['P4'] if i in [28, 29, 30] else ['P5'] if i in [31, 32] else [],
        specificationIds=['S2', 'S3'] if i <= 27 else [], exactTheoremNames=required,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event, emptyWholeBadEventTheorem=empty,
        nativeEvidence='Route headers and hashes only; no fresh native execution or literal AST/compiler refinement.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False))
    events = dict(wrong='empty on the displayed mathematical domain', no_answer='empty: complete returned result proved on the admitted domain',
        true_candidate_rejection='not applicable: no statistical rejection', calibration_rejection='not applicable: no calibration',
        exhaustion='empty: the complete finite construction/search returns on the admitted domain', fallback_failure='not applicable: no probabilistic fallback')
    probability.append(dict(challenge=i, status='empty-whole-event-proved-on-displayed-domain', algorithmRandomized=False,
        environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty, applicableEvents=events,
        domain=domains[i - 25], samplingLaw='any probability law supported on the displayed domain; deterministic client',
        wholeFailureBound=dict(numerator=0, denominator=1), engineeringTarget=dict(numerator=1, denominator=2**128),
        boundCoversWrongAndAbsentOutputs=True, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
        nativeRuntimeOrPhysicalFailureProbabilityClaimed=False))

row, prob = mathematics[-1], probability[-1]
allocation = 'Cryptopals.TimingProbabilityEntry.whole_failure_at_most_2pow_128'
row.update(status='conditional-whole-measure-bound-proved', wholeFailureAllocationTheorem=allocation,
    engineeringProfile=dict(pairedSamples=1025, attempts=1, tagBytes=20, serviceQueryCap=10496001),
    manualRouteOptions=dict(Python=dict(manual=True), CSharp=dict(manual=True)),
    referenceEngineeringEntry=dict(Python='solve_statistical(manual=False)', CSharp='SolveStatistical(manual: false)'),
    legacyReferenceProfile=dict(pairedSamples=65, attempts=2, queryCap=2662402),
    legacyReferenceEngineeringGuaranteeClaimed=False, nativeEngineeringProfileExecutionOpen=True)
prob.update(status='conditional-whole-measure-bound-proved', boundKind='measure-bound', algorithmRandomized=True,
    wholeAllocationTheorem=allocation, measureProbabilityLawRequired=True, samplerRejectionIncluded=True,
    samplingLaw='P is a probability measure; every SourceDraw coordinate is measurable; words are jointly independent; each has the uniformOn(wideWordSpace) law. Exact verifier and accepted virtual timing/noise model are required.',
    wholeFailureBound=dict(numerator=1, denominator=2**128), strictStrongerBoundAlsoChecked=True,
    allocationComponents=[dict(event='accepted source table has a bad candidate score', numerator=1, denominator=2**129, strict=True),
                          dict(event='any consumed source word is rejected', numerator=1, denominator=2**129, strict=True)],
    engineeringProfile=row['engineeringProfile'], calibrationStagePresent=False, extraFallbackStagePresent=False,
    seededFixtureOrPhysicalNetworkIIDClaimed=False, legacyReferenceEngineeringGuaranteeClaimed=False)
prob['applicableEvents'].update(wrong='empty under exact verifier soundness; explicitly present in the whole wrong-or-none event',
    no_answer='bounded in the complete bad-score or source-sampler rejection union',
    true_candidate_rejection='bad-score event includes failure to reconstruct/verify the true tag',
    exhaustion='full finite scan with no accepted output is included in the same whole event',
    fallback_failure='not applicable: one configured pass, no uncounted fallback')
for path in ['Python/Set4/hashes.py', 'Python/Set4/extension.py', 'Python/Set4/timing.py',
             'CSharp/Set4/Hashes.cs', 'CSharp/Set4/Extension.cs', 'CSharp/Set4/Timing.cs',
             'Python/Set1/aes128_manual.py', 'CSharp/Set1/Aes128Manual.cs']:
    assert path not in state['protectedSourceSha256']
    native[path] = digest(path)
assert [r['challenge'] for r in mathematics] == [r['challenge'] for r in probability] == list(range(25, 33))
for prob in probability:
    b, t = prob['wholeFailureBound'], prob['engineeringTarget']
    assert Fraction(b['numerator'], b['denominator']) <= Fraction(t['numerator'], t['denominator']) == Fraction(1, 2**128)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=list(range(25, 33)), mathematicalRows=mathematics,
    probabilityRows=probability, nextChallenge=33, completeFourthEightMathematicalDispositions=True,
    completeR104e2=False, completeMathematics=False, completeGoal=False,
    acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)}, sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256=native,
    retainedEvidenceSha256={p: digest(p) for p in [BASE + 'checkpoint_challenge_prefix_25_32.py', 'docs/CHALLENGE_SET4_MATHEMATICS.md']},
    nativeCodeExecuted=False, nativeCodeChanged=False, reservedSourceSha256=state['protectedSourceSha256'])
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted ordered component is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedRows=8, emptyWholeEvents=7,
                      wholeMeasureAllocations=1, nextChallenge=33, all66Complete=False)))

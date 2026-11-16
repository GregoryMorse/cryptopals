"""Accept the third eight domain-qualified mathematical/probability rows."""
from datetime import UTC, datetime
from fractions import Fraction
from hashlib import sha256
import ast
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/challenge-prefix-17-24.json'
PROOF = 'docs/benchmarks/challenge-set3-entry-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish','verify']


def read(path): return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT/path).read_bytes()).hexdigest()


state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
checked = subprocess.run([sys.executable,'-X','utf8',str(ROOT/(BASE+'checkpoint_challenge_set3_entry.py')),'verify'],
    cwd=ROOT,capture_output=True,text=True,encoding='utf8')
assert checked.returncode == 0, checked.stdout+checked.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeS3R1']

# These are mathematical source-route bindings, not tests or AST refinement.
# Reading the definitions does not import or execute the native modules.
bindings = [
    ('solve_manual','solve','SolveManual','Solve'),
    ('aes128_ctr_manual','aes128_ctr','CryptManual','Crypt'),
    ('solve_manual','solve','SolveManual','Solve'),
    ('recover_common_manual','recover_common','RecoverCommonManual','RecoverCommon'),
    ('solve','solve','Solve','Solve'),
    ('recent_seeds','recent_seeds','RecentSeeds','RecentSeeds'),
    ('clone_manual','clone','CloneManual','Clone'),
    ('recover_seeds_manual','recover_seed','RecoverSeedsManual','RecoverSeed'),
]
domains = [
    ['Honest fixed-key Boolean padding-validity oracle; complete CBC block framing with a strict PKCS#7-padded plaintext representation. No key/intermediate is a recovery input.'],
    ['AES-128 block key, 64-bit nonce, nonnegative offset and full data range below the 64-bit counter capacity.'],
    ['Shared fixed keystream; arbitrary ragged byte rows; true public row/column plaintext cribs.',
     'Strict declared score separation on columns not covered by derived crib masks. No probability that arbitrary English satisfies this is claimed.'],
    ['Shared fixed keystream and actual minimum-width truncation; every common plaintext prefix is returned.',
     'Strict declared score separation on the retained columns; full tails use the separately proved ragged route with its own admission.'],
    ['Published MT19937-32 rolling recurrence and 2002 scalar initialization; arbitrary 32-bit seed and finite output count. Period/primitivity is not asserted.'],
    ['Inclusive bounded timestamp window and complete list of matching first outputs; native timestamp domain is nonnegative and below 2^32.',
     'Exact singleton/first-match seed identification additionally requires transcript uniqueness; no universal unique decoder is asserted.'],
    ['Exactly 624 consecutive actual MT outputs from an admitted rolling state; arbitrary future count. Captured state is derived, not supplied.'],
    ['Full 0..65535 seed scan, arbitrary known-suffix transcript and complete matching candidates; singleton reference readout additionally requires uniqueness.',
     'Token engineering profile uses the existing configurable length 32 and window <=2000; legacy default length 16 remains a reference configuration.',
     'Authentic in-window positives are never missed; negative tokens are uniform over the finite 32-byte space; any positive/negative mixture is allowed.',
     'No MT-output uniformity or independence law is assumed; native profile selection/execution remains open.'],
]
claims = [
    'Boolean-oracle-only byte/block/CBC recovery and strict framed readout are exact; whole validity-query cost is at most 4352 per block.',
    'Manual little-endian nonce/counter CTR preserves length, inverts itself, composes arbitrary byte chunks and never wraps an admitted counter.',
    'Actual ragged columns, derived public crib masks, finite scoring, consistency guards and complete row restoration recover every admitted plaintext byte.',
    'Computed common width, real row truncation and full finite column reconstruction recover every retained plaintext prefix; the general ragged alternative is also proved.',
    'The concrete scalar initialization, rolling history/recurrence and finite MT output construction satisfy the published algorithmic equations.',
    'The complete in-window timestamp matching set is sound and contains the true seed; collisions remain explicit and unique readout is conditional.',
    'Untemper 624 actual generated observations, recover the advanced rolling state and predict every requested future output.',
    'Complete finite seed/token matching and inverse stream use are exact; whole 32-byte token false-classification failure is at most 2^-128 under the stated uniform-negative law.',
]
endpoints = [
    ['Cryptopals.PaddingOracleEntry.complete_framed_message','Cryptopals.PaddingOracleEntry.complete_oracle_cbc','Cryptopals.PaddingOracleEntry.complete_query_budget'],
    ['Cryptopals.CTR.crypt_twice','Cryptopals.CTR.crypt_chunking','Cryptopals.CTR.counter_nonce_byte','Cryptopals.CTR.counter_count_byte','Cryptopals.CTR.every_selected_counter_does_not_wrap'],
    ['Cryptopals.CTRTableRecovery.complete_ragged_recovery','Cryptopals.CTRTableRecovery.crib_derives_true_mask','Cryptopals.CTRTableRecovery.recover_rejection_iff','Cryptopals.CTRTableRecovery.successful_output_shape'],
    ['Cryptopals.CTRTableRecovery.complete_common_recovery','Cryptopals.CTRTableRecovery.common_width_encryption','Cryptopals.CTRTableRecovery.truncated_row_width','Cryptopals.CTRTableRecovery.complete_ragged_recovery'],
    ['Cryptopals.MersenneTwister.seeded_recurrence','Cryptopals.MersenneTwister.advance_retains_history','Cryptopals.MersenneTwister.next_output','Cryptopals.MersenneTwister.reference_first'],
    ['Cryptopals.TimestampSeed.recovered_seed_iff','Cryptopals.TimestampSeed.timestamp_search_complete','Cryptopals.TimestampSeed.one_output_cannot_identify_both','Cryptopals.Set3ChallengeLedger.unique_timestamp_readout','Cryptopals.Set3ChallengeLedger.timestamp_result_bound'],
    ['Cryptopals.MTClone.untemper_temper','Cryptopals.MTCloneObservation.clone_actual_observations','Cryptopals.MTCloneObservation.clone_predicts_after_observation'],
    ['Cryptopals.MTStream.known_suffix_search_complete','Cryptopals.MTStream.recovered_seed_iff_suffix_matches','Cryptopals.MTStream.unique_seed_recovered_first','Cryptopals.Set3ChallengeLedger.complete_16bit_candidate_bound','Cryptopals.Set3ChallengeLedger.recent_token_never_missed','Cryptopals.Set3ChallengeLedger.whole_24_engineering','Cryptopals.Set3ChallengeLedger.whole_24_mixture_engineering','Cryptopals.TokenUniformBound.detector_accepts_iff','Cryptopals.TokenUniformBound.engineering_18_bytes','Cryptopals.TokenUniformBound.legacy_16_union_bound_insufficient'],
]
native_pins = {}
math_rows, probability_rows = [], []
for i,(py_manual,py_reference,cs_manual,cs_reference) in enumerate(bindings,17):
    py_path=f'Python/Set3/Solution3_{i}.py'
    cs_path=f'CSharp/Set3/Solution3_{i}.cs'
    assert py_path not in state['protectedSourceSha256'] and cs_path not in state['protectedSourceSha256']
    py=(ROOT/py_path).read_text(encoding='utf8')
    cs=(ROOT/cs_path).read_text(encoding='utf8')
    functions={node.name for node in ast.parse(py).body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))}
    assert {py_manual,py_reference} <= functions
    for name in [cs_manual,cs_reference]: assert re.search(r'\b'+re.escape(name)+r'\s*\(',cs),name
    native_pins.update({py_path:digest(py_path),cs_path:digest(cs_path)})
    event=f'Cryptopals.Set3ChallengeLedger.Bad{i}' if i!=24 else 'Cryptopals.Set3ChallengeLedger.wholeNegative24'
    theorem=f'Cryptopals.Set3ChallengeLedger.no_bad_{i}' if i!=24 else 'Cryptopals.Set3ChallengeLedger.no_bad_24_det'
    required = endpoints[i-17]+[theorem]
    # A stale or misspelled mapping fails, rather than quietly becoming a row.
    for name in required: assert name in proof['theoremNames'],name
    math_rows.append(dict(challenge=i,mathematicalDispositionAccepted=True,
        status='general-manual-mathematics-proved-on-displayed-domain',
        claim=claims[i-17],domain=domains[i-17],dataDependentRecoveryAdmission=i in [19,20],
        manualRoutes=dict(Python=dict(path=py_path,entry=py_manual),CSharp=dict(path=cs_path,entry=cs_manual)),
        referenceRoutes=dict(Python=dict(path=py_path,entry=py_reference),CSharp=dict(path=cs_path,entry=cs_reference)),
        referenceReusesSameAlreadyManualAlgorithm=False,referenceSameAsManualLanguages=['Python','CSharp'] if i in [21,22] else [],
        researchPaperIds=['P1'] if i==17 else ['P2'] if i in [19,20] else ['P3'] if i>=21 else [],specificationIds=['S2','S3','S4'] if i==17 else ['S2','S3'] if i in [18,19,20] else [],
        exactTheoremNames=required,proofReceipt=PROOF,proofReceiptSha256=digest(PROOF),
        wholeBadEvent=event,emptyWholeBadEventTheorem=theorem,
        nativeEvidence='source route bindings and hashes reviewed; no fresh native execution in this mathematical component',
        nativeReferenceReleaseCheckOpen=True,literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False,completeWholeChallengeGoal=False))
    event_status = dict(
        wrong='empty on the admitted mathematical domain',
        no_answer='empty on the admitted domain; total return is included' if i in [17,19,20,24] else 'not applicable: total finite mathematical function',
        true_candidate_rejection='empty on the admitted separated-data domain' if False else 'not applicable: no statistical rejection stage',
        calibration_rejection='not applicable: no calibration',
        exhaustion='empty: the declared finite algorithm returns on the admitted domain',
        fallback_failure='not applicable: no probabilistic fallback')
    probability_rows.append(dict(challenge=i,status='empty-whole-event-proved-on-displayed-domain',
        algorithmRandomized=False,environmentMayBeRandom=True,wholeBadEvent=event,emptyEventTheorem=theorem,
        applicableEvents=event_status,domain=domains[i-17],
        samplingLaw='any law supported on the displayed admitted input domain; the algorithm itself is deterministic',
        wholeFailureBound=dict(numerator=0,denominator=1),
        engineeringTarget=dict(numerator=1,denominator=2**128),
        boundCoversWrongAndAbsentOutputs=True,
        quantitativeAdmissionPopulationBound=None,
        conditionalHeuristicRecovery=i in [19,20],
        proofReceipt=PROOF,proofReceiptSha256=digest(PROOF),
        nativeRuntimeOrPhysicalFailureProbabilityClaimed=False))
# The final row has a genuine nonempty finite-uniform event, not a zero-event label.
row=math_rows[-1];prob=probability_rows[-1]
assert row['challenge']==prob['challenge']==24
allocation='Cryptopals.Set3ChallengeLedger.whole_24_mixture_engineering'
row.update(emptyWholeBadEventTheorem=None,wholeFailureAllocationTheorem=allocation,
    engineeringProfile=dict(tokenBytes=32,windowMaximum=2000,seedFirst=0,seedLast=65535),
    legacyReferenceTokenBytes=16,referenceFirstMatchRequiresUniqueness=True,
    manualAdditionalEntries=dict(Python=['mt_stream_manual','reset_token_manual','token_seeds_manual'],
        CSharp=['CryptManual','ResetTokenManual','TokenSeedsManual']))
for name in row['manualAdditionalEntries']['Python']:
    assert any(isinstance(node,ast.FunctionDef) and node.name==name for node in ast.parse((ROOT/row['manualRoutes']['Python']['path']).read_text(encoding='utf8')).body)
for name in row['manualAdditionalEntries']['CSharp']:
    assert re.search(r'\b'+re.escape(name)+r'\s*\(', (ROOT/row['manualRoutes']['CSharp']['path']).read_text(encoding='utf8'))
prob.update(boundKind='finite-uniform-count',emptyEventTheorem=None,wholeAllocationTheorem=allocation,
    deterministicPartEmptyTheorem='Cryptopals.Set3ChallengeLedger.no_bad_24_det',
    samplingLaw='Any mixture of authentic in-window MT positives and 32-byte negative vectors uniform conditional on the searched now/window. No MT-word uniformity or IID assumption; mixture total weight is positive.',
    wholeFailureBound=dict(numerator=2001,denominator=256**32),uniformNegativeLawRequired=True,
    tokenBytes=32,windowMaximum=2000,uniformSampleSpaceSize=256**32,
    legacyReferenceTokenBytes=16,legacyDefaultBoundClaimed=False,
    uniqueSeedReadoutRequiresTranscriptUniqueness=True)
prob['applicableEvents'].update(wrong='Deterministic inverse/matching errors are empty; false negative-token provenance acceptance has the exact finite count bound.',
    no_answer='Authentic recent tokens and complete seed matching never omit their true candidate. Empty negative results are correct rejection; unique seed readout remains conditional.',
    true_candidate_rejection='Authentic in-window positives are never missed; all transcript-compatible seeds are retained.')
for index in [5,7]:
    math_rows[index]['uniqueSeedReadoutConditional']=True
    math_rows[index]['unconditionalUniqueSeedIdentificationClaimed']=False
    probability_rows[index]['unconditionalUniqueSeedIdentificationClaimed']=False
for path in ['Python/Set1/aes128_manual.py','CSharp/Set1/Aes128Manual.cs','Python/data.py','CSharp/Shared/Data.cs']:
    native_pins[path]=digest(path)
assert [r['challenge'] for r in math_rows] == [r['challenge'] for r in probability_rows] == list(range(17,25))
for row in probability_rows:
    bound=row['wholeFailureBound'];target=row['engineeringTarget']
    assert Fraction(bound['numerator'],bound['denominator']) <= Fraction(target['numerator'],target['denominator'])
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1,67)),acceptedChallengeIds=list(range(17,25)),
    mathematicalRows=math_rows,probabilityRows=probability_rows,
    nextChallenge=25,completeThirdEightMathematicalDispositions=True,
    completeR104e2=False,completeMathematics=False,completeGoal=False,
    acceptedSourceNameReceiptSha256={PROOF:digest(PROOF)},
    sourceSha256=proof['sourceSha256'],nativeRouteSourceSha256=native_pins,
    retainedEvidenceSha256={p:digest(p) for p in [BASE+'checkpoint_challenge_prefix_17_24.py','docs/CHALLENGE_SET3_MATHEMATICS.md']},
    nativeCodeExecuted=False,nativeCodeChanged=False,reservedSourceSha256=state['protectedSourceSha256'])
if mode=='finish':
    assert not (ROOT/TARGET).exists(), 'Accepted prefix is immutable; verify or create a new component'
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',acceptedMathematicalRows=8,
    exactEmptyWholeEvents=7,finiteUniformWholeAllocations=1,nativeRoutesPinned=len(native_pins),all66Complete=False,nextChallenge=25)))

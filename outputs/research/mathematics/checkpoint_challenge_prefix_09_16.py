"""Accept the second eight domain-qualified mathematical/probability rows."""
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
TARGET = 'docs/benchmarks/challenge-prefix-09-16.json'
PROOF = 'docs/benchmarks/challenge-set2-entry-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish','verify']


def read(path): return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT/path).read_bytes()).hexdigest()


state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
checked = subprocess.run([sys.executable,'-X','utf8',str(ROOT/(BASE+'checkpoint_challenge_set2_entry.py')),'verify'],
    cwd=ROOT,capture_output=True,text=True,encoding='utf8')
assert checked.returncode == 0, checked.stdout+checked.stderr
proof = read(PROOF)
assert proof['passed'] and proof['completeS2R1']

# These are mathematical source-route bindings, not tests or AST refinement.
# Reading the definitions does not import or execute the native modules.
bindings = [
    ('pkcs7_pad_manual','pkcs7_pad','PadManual','Pad'),
    ('aes128_cbc_decrypt_manual','aes128_cbc_decrypt','Aes128CbcDecryptManual','Aes128CbcDecrypt'),
    ('detect_mode_manual','detect_mode','DetectModeManual','DetectMode'),
    ('solve_manual','solve','SolveManual','Solve'),
    ('solve_manual','solve','SolveManual','Solve'),
    ('solve_manual','solve','SolveManual','Solve'),
    ('pkcs7_unpad_manual','pkcs7_unpad','Unpad','Unpad'),
    ('solve_manual','solve','SolveManual','Solve'),
]
domains = [
    ['Block size 1-255; arbitrary finite byte list, including empty data.'],
    ['Arbitrary AES-128 key and IV block vectors; finite complete-block plaintext; raw CBC padding is separate.'],
    ['The prescribed two-run chosen probe and prefix length 5-10; arbitrary key/state and fixed admitted oracle semantics.'],
    ['Fixed-key deterministic ECB suffix oracle; all byte values and suffix lengths, including empty; public length probe cap 256.'],
    ['The explicit sanitized profile grammar, chosen profile layouts and arbitrary AES key.'],
    ['Fixed-key/prefix/suffix ECB oracle; distinct chosen markers and actual padded block counts.',
     'The first-difference index, alignment and prefix metadata are derived from observations, not supplied.',
     'The aligned raw oracle has exactly the discovered number of prefix blocks; dictionary/length normalization is proved.',
     'Suffix and PKCS#7-tail bytes may depend on trial padding.'],
    ['Block size 1-255; every byte input and candidate output; valid suffix means positive count <= block size, complete alignment and exact repeated-count tail.'],
    ['Known aligned CBC target block with an editable preceding ciphertext block; arbitrary key/previous block/known and desired values; complete framing.'],
]
claims = [
    'Padding returns the prescribed PKCS#7 byte suffix and aligned length for all admitted block sizes.',
    'The concrete manual AES/CBC list program inverts encryption for every complete-block message and preserves lengths.',
    'The two-run block/boundary classifier accepts every admitted ECB setup and rejects every admitted CBC setup without a random-collision premise.',
    'Observed finite first length growth derives the suffix iteration count and complete dictionary recovery returns every secret.',
    'Chosen profile-block splicing decrypts and unpads to the exact administrator profile for every key.',
    'Observed finite first-difference/padding scans derive prefix metadata, normalize raw dictionary/length observations and recover the complete original suffix.',
    'Strict unpadding accepts exactly every aligned positive repeated-count tail and returns its prefix; all malformed tails reject.',
    'The preceding-ciphertext delta yields the arbitrary desired next plaintext block; sanitization, administrator marker and unaffected later-block equations are checked separately.',
]
endpoints = [
    ['Cryptopals.PKCS7.paddingCount_bounds','Cryptopals.PKCS7.padded_aligned','Cryptopals.PKCS7.full_block_padding','Cryptopals.PKCS7.padded_suffix'],
    ['Cryptopals.CBC.decrypt_encrypt','Cryptopals.CBC.encrypt_length','Cryptopals.CBC.decrypt_length'],
    ['Cryptopals.ModeDetection.oracle_ecb_detector_correct','Cryptopals.ModeDetection.cbc_detector_no_false_positive','Cryptopals.ModeDetection.cbc_can_repeat'],
    ['Cryptopals.EcbOracleDiscovery.length_growth_exact','Cryptopals.EcbOracleDiscovery.discovered_sizes_exact','Cryptopals.EcbOracleDiscovery.complete_observed_suffix','Cryptopals.SuffixAttack.actual_target_matches_oracle','Cryptopals.SuffixAttack.complete_suffix_recovery'],
    ['Cryptopals.ProfileAttack.sanitized_no_metacharacters','Cryptopals.ProfileAttack.chosen_profile_layout','Cryptopals.ProfileAttack.forge_admin_for_every_key'],
    ['Cryptopals.EcbOracleDiscovery.first_difference_exact','Cryptopals.EcbOracleDiscovery.fourth_block_inbounds','Cryptopals.EcbOracleDiscovery.observed_prefix_exact','Cryptopals.EcbOracleDiscovery.complete_observed_prefixed','Cryptopals.PrefixAttack.normalized_oracle'],
    ['Cryptopals.Set2ChallengeLedger.strict_padding_iff','Cryptopals.PaddingValidation.unpad_pad','Cryptopals.PaddingValidation.rejects_empty','Cryptopals.PaddingValidation.rejects_unaligned'],
    ['Cryptopals.BitflipAttack.chosen_plaintext_forgery','Cryptopals.BitflipAttack.third_block_unaffected','Cryptopals.BitflipAttack.quoted_has_no_metacharacters','Cryptopals.BitflipAttack.forged_admin_marker'],
]
native_pins = {}
math_rows, probability_rows = [], []
for i,(py_manual,py_reference,cs_manual,cs_reference) in enumerate(bindings,9):
    py_path=f'Python/Set2/Solution2_{i}.py'
    cs_path=f'CSharp/Set2/Solution2_{i}.cs'
    assert py_path not in state['protectedSourceSha256'] and cs_path not in state['protectedSourceSha256']
    py=(ROOT/py_path).read_text(encoding='utf8')
    cs=(ROOT/cs_path).read_text(encoding='utf8')
    functions={node.name for node in ast.parse(py).body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef))}
    assert {py_manual,py_reference} <= functions
    for name in [cs_manual,cs_reference]: assert re.search(r'\b'+re.escape(name)+r'\s*\(',cs),name
    native_pins.update({py_path:digest(py_path),cs_path:digest(cs_path)})
    event=f'Cryptopals.Set2ChallengeLedger.Bad{i}'
    theorem=f'Cryptopals.Set2ChallengeLedger.no_bad_{i}'
    required = endpoints[i-9]+[theorem]
    # A stale or misspelled mapping fails, rather than quietly becoming a row.
    for name in required: assert name in proof['theoremNames'],name
    math_rows.append(dict(challenge=i,mathematicalDispositionAccepted=True,
        status='general-manual-mathematics-proved-on-displayed-domain',
        claim=claims[i-9],domain=domains[i-9],dataDependentRecoveryAdmission=False,
        manualRoutes=dict(Python=dict(path=py_path,entry=py_manual),CSharp=dict(path=cs_path,entry=cs_manual)),
        referenceRoutes=dict(Python=dict(path=py_path,entry=py_reference),CSharp=dict(path=cs_path,entry=cs_reference)),
        referenceReusesSameAlreadyManualAlgorithm=False,referenceSameAsManualLanguages=['CSharp'] if i==15 else [],
        researchPaperIds=[],specificationIds=['S4'] if i in [9,15] else ['S2','S3','S4'],
        exactTheoremNames=required,proofReceipt=PROOF,proofReceiptSha256=digest(PROOF),
        wholeBadEvent=event,emptyWholeBadEventTheorem=theorem,
        nativeEvidence='source route bindings and hashes reviewed; no fresh native execution in this mathematical component',
        nativeReferenceReleaseCheckOpen=True,literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False,completeWholeChallengeGoal=False))
    event_status = dict(
        wrong='empty on the admitted mathematical domain',
        no_answer='empty on the admitted domain; total return is included' if i in [9,12,13,14,15] else 'not applicable: total finite mathematical function',
        true_candidate_rejection='empty on the admitted separated-data domain' if False else 'not applicable: no statistical rejection stage',
        calibration_rejection='not applicable: no calibration',
        exhaustion='empty: the declared finite algorithm returns on the admitted domain',
        fallback_failure='not applicable: no probabilistic fallback')
    probability_rows.append(dict(challenge=i,status='empty-whole-event-proved-on-displayed-domain',
        algorithmRandomized=False,environmentMayBeRandom=i in [11,12,13,14,16],wholeBadEvent=event,emptyEventTheorem=theorem,
        applicableEvents=event_status,domain=domains[i-9],
        samplingLaw='any law supported on the displayed admitted input domain; the algorithm itself is deterministic',
        wholeFailureBound=dict(numerator=0,denominator=1),
        engineeringTarget=dict(numerator=1,denominator=2**128),
        boundCoversWrongAndAbsentOutputs=True,
        quantitativeAdmissionPopulationBound=None,
        conditionalHeuristicRecovery=False,
        proofReceipt=PROOF,proofReceiptSha256=digest(PROOF),
        nativeRuntimeOrPhysicalFailureProbabilityClaimed=False))
for path in ['Python/Set1/aes128_manual.py','CSharp/Set1/Aes128Manual.cs','Python/data.py','CSharp/Shared/Data.cs']:
    native_pins[path]=digest(path)
assert [r['challenge'] for r in math_rows] == [r['challenge'] for r in probability_rows] == list(range(9,17))
for row in probability_rows:
    bound=row['wholeFailureBound'];target=row['engineeringTarget']
    assert Fraction(bound['numerator'],bound['denominator']) <= Fraction(target['numerator'],target['denominator'])
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1,67)),acceptedChallengeIds=list(range(9,17)),
    mathematicalRows=math_rows,probabilityRows=probability_rows,
    nextChallenge=17,completeSecondEightMathematicalDispositions=True,
    completeR104e2=False,completeMathematics=False,completeGoal=False,
    acceptedSourceNameReceiptSha256={PROOF:digest(PROOF)},
    sourceSha256=proof['sourceSha256'],nativeRouteSourceSha256=native_pins,
    retainedEvidenceSha256={p:digest(p) for p in [BASE+'checkpoint_challenge_prefix_09_16.py','docs/CHALLENGE_SET2_MATHEMATICS.md']},
    nativeCodeExecuted=False,nativeCodeChanged=False,reservedSourceSha256=state['protectedSourceSha256'])
if mode=='finish':
    assert not (ROOT/TARGET).exists(), 'Accepted prefix is immutable; verify or create a new component'
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',acceptedMathematicalRows=8,
    exactEmptyWholeEvents=8,nativeRoutesPinned=len(native_pins),all66Complete=False,nextChallenge=17)))

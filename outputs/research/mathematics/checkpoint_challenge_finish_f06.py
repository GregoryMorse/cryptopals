"""Accept the five complete, explicitly domain-qualified F06 mathematical rows."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/challenge-finish-f06.json'
PROOF = 'docs/benchmarks/challenge-set6-signature-entry-math-proofs.json'
BYTES = 'docs/benchmarks/challenge-set6-signature-byte-math-proofs.json'
mode = sys.argv[1]
assert mode in ['finish', 'verify']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None and state.get('liveOwnedSourceBuild') is None
for path, expected in state['protectedSourceSha256'].items(): assert digest(path) == expected
for helper in ['checkpoint_challenge_signature_entry.py', 'checkpoint_challenge_signature_bytes.py']:
    result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + helper)), 'verify'],
                            cwd=ROOT, capture_output=True, text=True, encoding='utf8')
    assert result.returncode == 0, result.stdout + result.stderr
proof, byteproof = read(PROOF), read(BYTES)
assert proof['passed'] and proof['completeF06Sources'] and byteproof['passed'] and byteproof['completeF06ByteBridge']
all_names = set(proof['theoremNames']) | set(byteproof['theoremNames'])
domains = [
    ['Distinct admitted odd primes greater than 2, message integer below their product, public exponent coprime to the totient, and valid native byte width.',
     'The public-input client chooses multiplier 2 internally. The actual two SHA-256 replay fingerprints must differ; this pair-separation premise is explicit and is not implied by distinct ciphertexts.',
     'The cache initially contains the original ciphertext fingerprint. Arbitrary replay histories, hash collisions and native random-multiplier retries are not claimed to have an unconditional bound. Zero-message blinding remains an explicit exception.'],
    ['General prefix domain: header*scale <= bound^3, 3*bound^2 < scale and (header+1)*scale <= modulus, with scale=256^tailWidth.',
     'The complete 1024-bit specialization derives these bounds for every byte header [0,1] ++ tail of length 39, an 89-byte suffix and modulus >= 2^1023. It proves the actual manual modular-power result decodes into the exact 128-byte header-plus-suffix block.',
     'Displayed lax prefix and strict-block predicates; no universal ASN.1-parser claim. Existing SHA-1/DigestInfo and strict-rejection certificates are retained.'],
    ['Canonical private key in 0..q-1, q>1, gcd(r,q)=1, a positive signing nonce <= the supplied limit, the signing equation and matching public observations.',
     'Exact order q of the admitted generator implies public-key separation. The finite client constructs its own candidates and receives no correct nonce/key as runtime input.',
     'All matching candidates are retained. Correct first-key readout uses the proved exact-order separation bridge. Arbitrary nonces outside the finite input interval and invalid DSA parameters are outside this admission.'],
    ['At least one ordered pair of input record positions has equal r, an in-range positive common nonce, both signing equations and unit r and signed s-difference.',
     'Exact generator order q, canonical private-key range and matching public observations; the client enumerates every pair rather than receiving the colliding pair as a runtime hint.',
     'Equal signatures and nonunit differences are explicitly rejected. The whole finite enumeration has exactly n(n-1)/2 pairs and never assumes a successful chosen pair.'],
    ['p,q>1, z<q, gcd(z,q)=1, computed r>0 and computed s coprime to q; all are visible arithmetic construction guards.',
     'The returned computed magic pair verifies for every hash under the p+1 generator model. The zero generator accepts exactly when its first exponent is positive in the displayed lax model.',
     'Strict signature validation rejects r=0; strict generator validation rejects 0 and p+1. No universal acceptance with a zero first exponent or arbitrary invalid z is claimed.'],
]
claims = [
    'Complete fixed-public-multiplier optional RSA observation and exact byte readout, with derived all-residue algebra and explicit replay-pair separation.',
    'Computed Newton ceiling and derived rounding room; complete actual 128-byte prefix reconstruction for every supported digest tail, plus strict outside-window rejection.',
    'Complete positive bounded-nonce candidate enumeration and correct first-key readout from exact generator order; all candidates are constructed from public observations.',
    'Complete ordered-record pair enumeration, signed inverse nonce/private reconstruction and correct first-key readout, with exact finite pair work.',
    'Guarded computed r/s/inverse construction verifies for every hash, with exact zero-generator acceptance and strict rejection boundaries.',
]
endpoints = [
    ['Cryptopals.RsaBlindingEntry.complete_observation', 'Cryptopals.RsaBlindingEntry.complete_hashed_observation',
     'Cryptopals.RsaBlindingEntry.doubling_has_no_nonzero_fixed_point', 'Cryptopals.RsaBlindingEntry.doubled_ciphertext_fresh',
     'Cryptopals.RsaBlindingEntry.zero_blinding_exception', 'Cryptopals.RsaBlindingEntry.no_bad_41_fixed'],
    ['Cryptopals.SignatureWindowEntry.ceiling_window', 'Cryptopals.SignatureWindowEntry.construct_complete',
     'Cryptopals.SignatureWindowEntry.strict_outside_rejected', 'Cryptopals.SignatureWindowEntry.complete_1024_prefix',
     'Cryptopals.SignatureBytesEntry.decode_fixed_bytes', 'Cryptopals.SignatureBytesEntry.window_byte_prefix',
     'Cryptopals.SignatureBytesEntry.returned_manual_byte_prefix', 'Cryptopals.SignatureBytesEntry.no_bad_42',
     'Cryptopals.SignatureBytesEntry.no_bad_1024', 'Cryptopals.SignatureBytesEntry.returned_128_byte_prefix',
     'Cryptopals.SignatureCubeConstruction.constructed_strict_rejected'],
    ['Cryptopals.NonceSearchEntry.signed_inverse_correct', 'Cryptopals.NonceSearchEntry.separated_of_exact_order',
     'Cryptopals.NonceSearchEntry.nonce_candidates_iff', 'Cryptopals.NonceSearchEntry.nonce_candidate_complete',
     'Cryptopals.NonceSearchEntry.nonce_finite_work', 'Cryptopals.NonceSearchEntry.nonce_first_key', 'Cryptopals.NonceSearchEntry.no_bad_43'],
    ['Cryptopals.NonceSearchEntry.pair_count', 'Cryptopals.NonceSearchEntry.pair_at_positions',
     'Cryptopals.NonceSearchEntry.repeated_candidate_correct', 'Cryptopals.NonceSearchEntry.repeated_complete',
     'Cryptopals.NonceSearchEntry.repeated_finite_work', 'Cryptopals.NonceSearchEntry.repeated_first_key',
     'Cryptopals.NonceSearchEntry.equal_s_rejected', 'Cryptopals.NonceSearchEntry.nonunit_difference_rejected',
     'Cryptopals.NonceSearchEntry.no_bad_44'],
    ['Cryptopals.DsaParameterEntry.magic_signed_equation', 'Cryptopals.DsaParameterEntry.magic_exponent',
     'Cryptopals.DsaParameterEntry.complete_magic_verification', 'Cryptopals.DsaParameterEntry.construct_complete',
     'Cryptopals.DsaParameterEntry.returned_magic_verifies', 'Cryptopals.DsaParameterEntry.zero_case_exact',
     'Cryptopals.DsaParameterEntry.zero_r_strictly_rejected', 'Cryptopals.DsaParameterEntry.no_bad_45'],
]
events = [('RsaBlindingEntry.Bad41Fixed', 'RsaBlindingEntry.no_bad_41_fixed'),
          ('SignatureBytesEntry.Bad42', 'SignatureBytesEntry.no_bad_42'),
          ('NonceSearchEntry.Bad43', 'NonceSearchEntry.no_bad_43'),
          ('NonceSearchEntry.Bad44', 'NonceSearchEntry.no_bad_44'),
          ('DsaParameterEntry.Bad45', 'DsaParameterEntry.no_bad_45')]
native, rows, probabilities = {}, [], []
for index, challenge in enumerate(range(41, 46)):
    pyp, csp = f'Python/Set6/Solution6_{challenge}.py', f'CSharp/Set6/Solution6_{challenge}.cs'
    for path, names, pattern in [(pyp, ['solve_manual', 'solve'], r'^\s*def '), (csp, ['SolveManual', 'Solve'], r'\b')]:
        assert path not in state['protectedSourceSha256']
        native[path] = digest(path)
        for name in names: assert re.search(pattern + re.escape(name) + r'\s*\(', (ROOT / path).read_text(encoding='utf8'), re.M)
    assert set(endpoints[index]) <= all_names
    event, empty = ['Cryptopals.' + name for name in events[index]]
    rows.append(dict(challenge=challenge, mathematicalDispositionAccepted=True,
        status='general-manual-mathematics-proved-on-displayed-domain', claim=claims[index], domain=domains[index],
        researchPaperIds=(['P9'] if challenge == 41 else ['P11'] if challenge == 42 else ['P12'] if challenge == 45 else []),
        specificationIds=['S9'] if challenge >= 43 else [],
        manualRoutes=dict(Python=dict(path=pyp, entry='solve_manual'), CSharp=dict(path=csp, entry='SolveManual')),
        referenceRoutes=dict(Python=dict(path=pyp, entry='solve'), CSharp=dict(path=csp, entry='Solve')),
        challengeBinding=dict(Python=pyp, CSharp=csp), exactTheoremNames=endpoints[index],
        proofReceipt=BYTES if challenge == 42 else PROOF, proofReceiptSha256=digest(BYTES if challenge == 42 else PROOF),
        wholeBadEvent=event, emptyWholeBadEventTheorem=empty,
        nativeEvidence='Binding signatures and hashes only; no native protocol execution or literal AST/compiler refinement.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False))
    probabilities.append(dict(challenge=challenge, status='empty-whole-event-proved-on-displayed-domain',
        algorithmRandomized=False, environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty,
        applicableEvents=dict(wrong='empty for the complete constructed return on the displayed domain',
            no_answer='empty under the stated input/observation admission; unsupported observations are propagated or rejected explicitly',
            true_candidate_rejection='empty: actual candidates and all eligible pairs are constructed and retain the admitted result',
            calibration_rejection='not applicable: no calibration stage',
            exhaustion='empty: complete finite arithmetic, bounded positive-nonce and ordered-pair enumeration',
            fallback_failure='not applicable: no extra randomized fallback'),
        domain=domains[index], samplingLaw='any probability law supported on the displayed algebraic/observation domain; no unproved concrete hash or native retry law is inferred',
        wholeFailureBound=dict(numerator=0, denominator=1), engineeringTarget=dict(numerator=1, denominator=2**128),
        boundCoversWrongAndAbsentOutputs=True, proofReceipt=BYTES if challenge == 42 else PROOF,
        proofReceiptSha256=digest(BYTES if challenge == 42 else PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False))
rows[0]['hashedReplayPairSeparationUnconditionalClaimed'] = False
rows[2]['firstKeyUniquenessRequiresExactGeneratorOrder'] = True
rows[3]['firstKeyUniquenessRequiresExactGeneratorOrder'] = True
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=list(range(41, 46)), mathematicalRows=rows,
    probabilityRows=probabilities, completeF06MathematicalDispositions=True, completeF06Sources=True,
    completeByteParserComposition=True, nextChallenge=46, completeR104e2=False, completeMathematics=False, completeGoal=False,
    acceptedSourceNameReceiptSha256={PROOF: digest(PROOF), BYTES: digest(BYTES)}, sourceSha256=byteproof['sourceSha256'],
    nativeRouteSourceSha256=native,
    retainedEvidenceSha256={p: digest(p) for p in [BASE + 'checkpoint_challenge_finish_f06.py', 'docs/CHALLENGE_SET6_SIGNATURE_MATHEMATICS.md', 'docs/CHALLENGE_SET6_SIGNATURE_BYTES_WORK.md']},
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'])
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted component is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedNewRows=5, nextChallenge=46)))

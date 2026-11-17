"""Accept the complete existing MD4 mathematical algorithm without native code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/paper-scope-p19-p20.json'
TARGET = 'docs/benchmarks/challenge-finish-f10.json'


def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))


def check(mode):
    assert mode in ['finish', 'verify']
    result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / 'outputs/research/mathematics/checkpoint_paper_scope_p19_p20.py'), 'verify'],
                            cwd=ROOT, capture_output=True, text=True, encoding='utf8')
    assert result.returncode == 0, result.stdout + result.stderr
    proof = read(PROOF)
    assert all(proof[field] for field in ['passed', 'corrected124ConditionCollisionProved',
        'completeSourceFailureEventEmpty', 'completeWordStepScheduleProved', 'completeR104b4'])
    assert not proof['actualMD4SamplingLawProved'] and not proof['actualPaperOptimizedAverageProved']
    groups = {
        'MD4CompleteSchedule55': ['complete_result', 'complete_correct_with_work', 'complete_numeric_work',
            'complete_fallback_work', 'no_wrong_or_exhaustion', 'failure_event_empty', 'failure_probability_zero', 'engineering_failure_bound'],
        'MD4HostComplete55': ['raw_word_attempt_eq_model', 'verified_bytes_eq_model', 'complete_counted_collision'],
        'MD4ExecutableSource55': ['source_program_succeeds_with_path_and_shields'],
        'MD4Paper124Collision55': ['corrected_paper_collision'],
        'MD4SourceByteBridge55': ['decode_encode', 'encode_decode', 'attempt_bytes_collision'],
        'MD4WordEncoding55': ['differential_block_words'],
    }
    names = ['Cryptopals.' + namespace + '.' + name for namespace, values in groups.items() for name in values]
    assert set(names) <= set(proof['theoremNames'])
    domain = [
        'Every finite list of 64-byte initial blocks, without a random or independent input requirement.',
        'The complete ordered Wang/Naito modifier, reset-based nineteen-bit selector and independent full-path/full-padded-digest verifier are used.',
        'Exhaustion of supplied inputs invokes the same computed modifier on a zero input, not an embedded collision pair.',
        'Complete work is bounded in forward/inverse word-step units; byte/control/array costs and native runtime/resource failures are separate.',
        'The corrected 124-condition paper theorem and the actual stronger source shield domain remain separately explicit; paper trial probabilities and optimized averages retain their own hypotheses.',
    ]
    event = 'Cryptopals.MD4CompleteSchedule55.failure'
    empty = 'Cryptopals.MD4CompleteSchedule55.no_wrong_or_exhaustion'
    row = dict(challenge=55, mathematicalDispositionAccepted=True,
        status='complete-manual-mathematics-with-computed-deterministic-completion',
        claim='The complete measured/source-equivalent Wang/Naito program returns distinct complete bytes with the specified modular differential and equal ordinary padded MD4 digests, with all failed/fallback work bounded.',
        domain=domain, researchPaperIds=['P19', 'P20'], exactTheoremNames=names,
        proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event, emptyWholeBadEventTheorem=empty,
        nativeEvidence='Existing mathematical source/result correspondence only; no native challenge code read or executed in this pass.',
        nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
        outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
    probability = dict(challenge=55, status='empty-whole-event-proved-for-every-finite-input-sequence',
        algorithmRandomized=False, environmentMayBeRandom=True, wholeBadEvent=event, emptyEventTheorem=empty,
        applicableEvents=dict(wrong='empty: every computed return has distinct bytes and equal complete padded MD4 digests',
            no_answer='empty: the source-shaped zero-input completion is computed and succeeds',
            true_candidate_rejection='independent final checks are derived for every returned candidate',
            calibration_rejection='not applicable: no calibration',
            exhaustion='included: all supplied failed starts and inner trials precede the computed completion',
            fallback_failure='empty: the same computed fallback algorithm is proved to succeed'), domain=domain,
        samplingLaw='any input-choice measure; no IID, prepared-block distribution or paper trial-law premise is needed',
        wholeFailureBound=dict(numerator=0, denominator=1), engineeringTarget=dict(numerator=1, denominator=2**128),
        boundCoversWrongAndAbsentOutputs=True, proofReceipt=PROOF, proofReceiptSha256=digest(PROOF),
        nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=[55], mathematicalRows=[row], probabilityRows=[probability],
        completeF10MathematicalDispositions=True, acceptedSourceNameReceiptSha256={PROOF: digest(PROOF)},
        sourceSha256=proof['sourceSha256'], nativeRouteSourceSha256={},
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_md4_challenge55.py', 'docs/CHALLENGE55_MATHEMATICS.md']},
        exactComponentQueriesReused=True, checkedReceiptUnionNames=proof['checkedReceiptUnionNames'],
        freshJoinedSourceBuild=False, nativeCodeChanged=False, nativeCodeExecuted=False,
        completeR104e2=False, completeMathematics=False, completeGoal=False, deferredChallengeIds=[47, 48], nextChallenge=56)
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallenge=55,
        reusedExactEndpoints=len(names), completeSourceWrongOrNoneEventEmpty=True, nextChallenge=56)))


if __name__ == '__main__':
    check(sys.argv[1])

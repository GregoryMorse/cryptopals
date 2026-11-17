"""Accept 52–54 and join the unchanged 49–51 mathematical component."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

from check_collision_challenge_entry import check

ROOT = Path(__file__).resolve().parents[1]
PROOF = 'docs/benchmarks/challenge-set7-collision-entry-math-proofs.json'
PRIOR = 'docs/benchmarks/challenge-finish-f08.json'
TARGET = 'docs/benchmarks/challenge-prefix-49-54.json'


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


def rows(mode):
    assert mode in ['finish', 'verify']
    check('verify')
    proof, prior = read(PROOF), read(PRIOR)
    assert prior['passed'] and prior['completeF08MathematicalDispositions']
    for path, expected in prior['acceptedSourceNameReceiptSha256'].items(): assert digest(path) == expected
    mathematics, probabilities = list(prior['mathematicalRows']), list(prior['probabilityRows'])
    definitions = [
        (52, ['P16'],
         'Computed full multicollision and concatenated-hash collision, distinct equal-length bytes and ordinary strengthening; both independent and shared-prefix scorers complete deterministically.',
         ['Arbitrary compression maps on the displayed finite states; injective manual state encodings and 16-byte counter blocks with sufficient field room.',
          'The concrete cascade uses 8-bit and 16-bit states, derives the first successful level at most 17, and charges all preceding levels and final checks.',
          'The general Joux constructor is separately quantified over admitted finite state spaces; no birthday-tail premise or successful pair is an algorithm input.'],
         {'CollisionChallengeEntry': ['complete52'],
          'CollisionJouxController': ['build_total', 'generated_messages_distinct', 'generated_padded_collision'],
          'CollisionCascadePublic': ['source_complete_work', 'source_failure_empty', 'padding_exact_bytes'],
          'CollisionCascadeTree': ['run_total', 'returned_combined_collision', 'complete_query_bound', 'whole_failure_impossible']}),
        (53, ['P17'],
         'Complete supplied-target second preimage from computed expandable stages, occupied-state bridge and corrected suffix; whole failure and full query work are proved on the displayed conditional model.',
         ['Population 65536, 2 <= k <= 12, arbitrary supplied target content with exactly 2^k blocks of 16 bytes.',
          'The manual candidate allocator excludes every supplied target block; a bridge therefore proves distinctness without a target domain-byte restriction.',
          'Offline conditional fresh-coordinate law: CollisionRequestExpandable.FreshModel for the actual reached stage contexts and all 23 attempts.',
          'Online conditional fresh-coordinate law: BridgeFreshModel for CollisionArbitraryTarget.context and its actual occupied-state set and allocated candidates.',
          'Finite nonempty uniformly weighted input universe supporting the two displayed reached-context laws; neither is asserted for actual truncated AES.',
          'Full compression work charges retries, dummy hashing, both target passes, bridge probes and final guards. Manual exclusion preparation and storage have separate finite units.'],
         {'CollisionArbitraryTarget': ['target_positive', 'candidate_guarantees', 'returned_correct', 'returns_on_hit', 'failure_covered', 'failure_count', 'failure_probability'],
          'CollisionArbitraryTargetWork': ['full_query_bound'],
          'CollisionExpandableSelection': ['selected_length'],
          'CollisionPaperErrata': ['corrected_processed_count_bridge_length']}),
        (54, ['P18'],
         'Computed pairwise and dynamic diamonds, saved complete paths and later-prefix reveal reach their own prior length/root commitments; all failed fast work and fallback are charged.',
         ['Population 65536, depth <= 10, exactly 2^depth leaves, supplied block-aligned prefix, and total strengthening bit length fitting the 64-bit field.',
          'The root and public total length are committed before prefix content is supplied; different valid builder routes may have different roots.',
          'Pairwise offline FreshModel and actual reached bridge-context BridgeFreshModel on a finite nonempty uniformly weighted universe.',
          'The continuing dynamic route uses actual multi-start matching and complete pairwise fallback; its whole failure is pointwise contained in the baseline event.',
          'No numerical completion law is assumed for the nominal short matching quantum; full compression work includes discarded fast calls, fallback, both commitment calls, prefix processing, bridge probes and final verification.',
          'Concrete truncated-AES freshness, host/runtime semantics and physical distribution claims remain outside the mathematical acceptance.'],
         {'CollisionReliabilityPublic': ['herding_run_correct', 'herding_failure_covered', 'herding_failure_count', 'herding_failure_probability'],
          'CollisionDynamicHerding': ['run_correct', 'baseline_success_preserved', 'default_complete_query_bound', 'failure_subset', 'failure_count', 'failure_probability', 'default_failure_probability']})]
    for challenge, papers, claim, domain, groups in definitions:
        names = ['Cryptopals.' + namespace + '.' + name for namespace, values in groups.items() for name in values]
        assert set(names) <= set(proof['theoremNames']), set(names) - set(proof['theoremNames'])
        deterministic = challenge == 52
        event = ('negation of complete returned distinct padded multicollision/cascade correctness or no output'
                 if deterministic else ('Cryptopals.CollisionArbitraryTarget.failure' if challenge == 53 else
                 'Cryptopals.CollisionDynamicHerding.failure and the complete pairwise herdingFailure baseline'))
        empty = 'Cryptopals.CollisionCascadePublic.source_failure_empty' if deterministic else None
        allocation = None if deterministic else ('Cryptopals.CollisionArbitraryTarget.failure_probability' if challenge == 53 else
                                                 'Cryptopals.CollisionDynamicHerding.default_failure_probability')
        row = dict(challenge=challenge, mathematicalDispositionAccepted=True,
            status='general-manual-mathematics-proved-on-displayed-domain' if deterministic else 'whole-recovery-proved-under-explicit-fresh-coordinate-laws',
            claim=claim, domain=domain, researchPaperIds=papers, exactTheoremNames=names,
            proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), wholeBadEvent=event,
            emptyWholeBadEventTheorem=empty, wholeFailureAllocationTheorem=allocation,
            nativeEvidence='Mathematical source only; no native source read or executed. Runtime correspondence and efficient/reference route checks remain delegated.',
            nativeReferenceReleaseCheckOpen=True, literalAstOrCompilerVerificationClaimed=False,
            outsideDomainProbabilityClaimed=False, completeWholeChallengeGoal=False)
        probability = dict(challenge=challenge, status='empty-whole-event' if deterministic else 'conditional-finite-uniform-whole-count-bound',
            algorithmRandomized=not deterministic, environmentMayBeRandom=True, wholeBadEvent=event,
            emptyEventTheorem=empty, wholeAllocationTheorem=allocation, domain=domain,
            boundKind='empty-event' if deterministic else 'conditional-finite-count',
            applicableEvents=dict(wrong='empty: every returned full message passes the proved actual final guards',
                no_answer='empty by finite pigeonhole completion' if deterministic else 'included in full stage/diamond exhaustion or online bridge miss',
                true_candidate_rejection='empty on the deterministic domain' if deterministic else 'all duplicate-parent and final-guard rejections included in the whole failure event',
                calibration_rejection='not applicable: no calibration stage',
                exhaustion='empty by the derived finite completion cap' if deterministic else 'all attempted batches, retries and bridge misses included',
                fallback_failure='not applicable' if challenge != 54 else 'dynamic/fallback whole failure is contained in baseline whole failure'),
            samplingLaw='any law on the displayed deterministic domain' if deterministic else 'finite uniform whole-universe law with the explicit conditional reached-context coordinate factorizations',
            wholeFailureBound=dict(numerator=0 if deterministic else 1, denominator=1 if deterministic else 2**128),
            engineeringTarget=dict(numerator=1, denominator=2**128), boundCoversWrongAndAbsentOutputs=True,
            proofReceipt=PROOF, proofReceiptSha256=digest(PROOF), nativeRuntimeOrPhysicalFailureProbabilityClaimed=False)
        if not deterministic:
            probability.update(uniformReachedHistoryLawRequired=True, concreteCompressionPopulationLawProved=False,
                conditionalLawPremises=[d for d in domain if 'law' in d or 'FreshModel' in d],
                countBoundTheorem='Cryptopals.CollisionArbitraryTarget.failure_count' if challenge == 53 else 'Cryptopals.CollisionDynamicHerding.failure_count',
                allRejectedAndExhaustedBranchesIncluded=True,
                allocationComponents=[dict(numerator=1023, denominator=2**138), dict(numerator=1, denominator=2**138)])
        mathematics.append(row)
        probabilities.append(probability)
    sources = dict(prior['sourceSha256'])
    for path, expected in proof['sourceSha256'].items():
        assert path not in sources or sources[path] == expected
        sources[path] = expected
    accepted_proofs = dict(prior['acceptedSourceNameReceiptSha256'], **{PROOF: digest(PROOF)})
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        requiredChallengeIds=list(range(1, 67)), acceptedChallengeIds=list(range(49, 55)),
        mathematicalRows=mathematics, probabilityRows=probabilities, completeF09MathematicalDispositions=True,
        complete49To54MathematicalDispositions=True, deferredChallengeIds=[47, 48], nextChallenge=55,
        acceptedSourceNameReceiptSha256=accepted_proofs, sourceSha256=sources, nativeRouteSourceSha256={},
        retainedEvidenceSha256={p: digest(p) for p in ['scripts/check_collision_challenge_rows.py',
            'docs/CHALLENGE_SET7_COLLISION_MATHEMATICS.md', PRIOR]},
        completeR104e2=False, completeMathematics=False, completeGoal=False, nativeCodeChanged=False, nativeCodeExecuted=False)
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', acceptedChallengeIds=list(range(49, 55)),
                         deferred=[47, 48], nextChallenge=55)))


if __name__ == '__main__':
    rows(sys.argv[1])

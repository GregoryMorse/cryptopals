"""Project accepted mathematics and the first open challenge."""
from fractions import Fraction
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
BENCH=ROOT/'docs/benchmarks'
TARGETS=['challenge-mathematics-1-66.json','mathematical-probability-ledger.json']
mode=sys.argv[1]
assert mode in ['write','verify']


def digest(path): return sha256((ROOT/path).read_bytes()).hexdigest()
def read(path): return json.loads((ROOT/path).read_text(encoding='utf8'))


state=read('outputs/research/mathematics/controller-wip.json')
assert state['liveOwnedProcess'] is None
for path,expected in state['protectedSourceSha256'].items(): assert digest(path)==expected
exception=read('docs/benchmarks/pure-math-execution-contracts.json')['executionException']
authorized_deferred=exception['deferredChallengeIds']
assert authorized_deferred == []
finish = read('docs/benchmarks/mathematics-finish-rounds.json')
pending_challenges = {challenge for round_card in finish['rounds']
    if round_card['status'] == 'pending' for challenge in round_card['challenges']}
files=[p for p in BENCH.iterdir() if re.fullmatch(r'challenge-(?:prefix-\d\d-\d\d|finish-f\d\d)\.json',p.name)]
files.sort(key=lambda p:(read(p.relative_to(ROOT).as_posix())['acceptedChallengeIds'][0],
    -len(read(p.relative_to(ROOT).as_posix())['acceptedChallengeIds']),p.name))
assert files
prefixes={};mathematics={};probability={};source_pins={};native_pins={}
for file in files:
    path=file.relative_to(ROOT).as_posix()
    receipt=read(path)
    assert receipt['passed'] and receipt['pureMathematicsOnly'] and not receipt['completeGoal']
    assert receipt['requiredChallengeIds']==list(range(1,67))
    ids=receipt['acceptedChallengeIds']
    assert [r['challenge'] for r in receipt['mathematicalRows']]==ids
    assert [r['challenge'] for r in receipt['probabilityRows']]==ids
    assert ids and ids==list(range(ids[0],ids[-1]+1)),('Noncontiguous component',path)
    proof_names=set()
    for proof_path,expected in receipt['acceptedSourceNameReceiptSha256'].items():
        assert digest(proof_path)==expected
        proof=read(proof_path)
        assert proof['passed'] and not proof['completeGoal']
        proof_names.update(proof['theoremNames'])
    for collection in ['sourceSha256','nativeRouteSourceSha256','retainedEvidenceSha256']:
        for source,expected in receipt[collection].items():
            resolved=(ROOT/source).resolve()
            assert resolved.is_relative_to(ROOT) and source not in state['protectedSourceSha256']
            assert digest(source)==expected,source
            if collection=='retainedEvidenceSha256':continue
            pins=source_pins if collection=='sourceSha256' else native_pins
            assert source not in pins or pins[source]==expected
            pins[source]=expected
    for row,prob in zip(receipt['mathematicalRows'],receipt['probabilityRows'],strict=True):
        assert row['mathematicalDispositionAccepted'] and set(row['exactTheoremNames'])<=proof_names
        assert row['wholeBadEvent']==prob['wholeBadEvent']
        kind=prob.get('boundKind','empty-event')
        if kind=='empty-event':
            assert row['emptyWholeBadEventTheorem']==prob['emptyEventTheorem']
            assert prob['emptyEventTheorem'] in proof_names
        else:
            assert kind in ['finite-uniform-count','conditional-finite-count','conditional-finite-pair-count','conditional-measure-bound','measure-bound']
            assert row['emptyWholeBadEventTheorem'] is None and prob['emptyEventTheorem'] is None
            assert row['wholeFailureAllocationTheorem']==prob['wholeAllocationTheorem']
            assert prob['wholeAllocationTheorem'] in proof_names
            assert prob['boundCoversWrongAndAbsentOutputs']
            if kind=='finite-uniform-count':
                assert prob['deterministicPartEmptyTheorem'] in proof_names
                assert prob['uniformNegativeLawRequired']
            elif kind=='conditional-finite-count':
                assert prob['uniformReachedHistoryLawRequired'] and not prob['concreteCompressionPopulationLawProved']
                assert prob['conditionalLawPremises'] and prob['countBoundTheorem'] in proof_names
                assert prob['allRejectedAndExhaustedBranchesIncluded']
                allocation=sum(Fraction(part['numerator'],part['denominator']) for part in prob['allocationComponents'])
                assert allocation<=Fraction(1,2**128)
            elif kind=='conditional-finite-pair-count':
                assert prob['fullDerivedTagPairLawRequired'] and prob['kdfAndMacTermsIncluded']
                assert not prob['concreteShaHmacPopulationLawProved']
                assert prob['countBoundTheorem'] in proof_names and prob['pairCountTheorem'] in proof_names
                assert prob['allRejectedAndExhaustedBranchesIncluded']
                allocation=sum(Fraction(part['numerator'],part['denominator']) for part in prob['allocationComponents'])
                assert allocation<=Fraction(1,2**128)
            elif kind=='conditional-measure-bound':
                assert prob['populationHypothesis'] == 'Cryptopals.RC4ScoreMomentTotal.H_RC4'
                assert not prob['populationHypothesisProved'] and prob['measureProbabilityLawRequired']
                assert prob['calibrationStagePresent'] and prob['calibrationRejectionIncluded']
                assert not prob['extraFallbackStagePresent']
                allocation=sum(Fraction(part['numerator'],part['denominator']) for part in prob['allocationComponents'])
                assert allocation<=Fraction(1,2**128)
            else:
                assert prob['measureProbabilityLawRequired'] and prob['samplerRejectionIncluded']
                assert not prob['calibrationStagePresent'] and not prob['extraFallbackStagePresent']
                allocation=sum(Fraction(part['numerator'],part['denominator']) for part in prob['allocationComponents'])
                assert allocation<=Fraction(1,2**128)
        bound=prob['wholeFailureBound'];target=prob['engineeringTarget']
        assert Fraction(bound['numerator'],bound['denominator'])<=Fraction(target['numerator'],target['denominator'])==Fraction(1,2**128)
        assert list(prob['applicableEvents'])==['wrong','no_answer','true_candidate_rejection','calibration_rejection','exhaustion','fallback_failure']
        if row['challenge'] in mathematics:
            assert mathematics[row['challenge']]==row and probability[row['challenge']]==prob,('Conflicting accepted overlap',path,row['challenge'])
        else:
            skipped=set(range(1,row['challenge']))-set(mathematics)
            assert skipped <= pending_challenges,('Unplanned skipped challenge',path,row['challenge'])
            mathematics[row['challenge']]=row
            probability[row['challenge']]=prob
    prefixes[path]=digest(path)
ids=sorted(mathematics)
assert set(ids)<=set(range(1,67))
contiguous=[]
for challenge in range(1,67):
    if challenge not in mathematics:break
    contiguous.append(challenge)
remaining=[i for i in range(1,67) if i not in mathematics]
deferred=[i for i in authorized_deferred if i in remaining]
actionable=[i for i in remaining if i not in deferred]
complete=len(ids)==66
common=dict(passed=True,pureMathematicsOnly=True,status='complete' if complete else 'partial',
    requiredChallengeIds=list(range(1,67)),acceptedChallengeIds=ids,
    acceptedContiguousChallengeIds=contiguous, deferredChallengeIds=deferred,
    remainingChallengeIds=remaining,nextChallenge=actionable[0] if actionable else None,
    firstUnacceptedChallenge=remaining[0] if remaining else None,
    prefixReceiptSha256=prefixes,sourceSha256=source_pins,nativeRouteSourceSha256=native_pins,
    completeR104e2=False,all66MathematicalRowsPresent=complete,
    completeMathematics=False,completeGoal=False,
    nativeRouteExecutionEvidenceAccepted=False,reservedSourceSha256=state['protectedSourceSha256'],
    projectionHelperSha256={'outputs/research/mathematics/publish_challenge_math_ledgers.py':digest('outputs/research/mathematics/publish_challenge_math_ledgers.py')})
for filename,rows in zip(TARGETS,[[mathematics[i] for i in ids],[probability[i] for i in ids]],strict=True):
    result=dict(**common,rows=rows)
    path=BENCH/filename
    if mode=='write':path.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
    else:assert json.loads(path.read_text(encoding='utf8'))==result,filename
print(json.dumps(dict(passed=True,verified=mode=='verify',acceptedRows=len(ids),remaining=66-len(ids),
    nextChallenge=common['nextChallenge'],all66Complete=False)))

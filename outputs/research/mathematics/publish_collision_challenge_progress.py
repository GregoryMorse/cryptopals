"""Register checked F09 while preserving the user-deferred F07 frontier."""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def write(path, value): (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


receipt = 'docs/benchmarks/challenge-prefix-49-54.json'
proof = 'docs/benchmarks/challenge-set7-collision-entry-math-proofs.json'
accepted, evidence = read(receipt), read(proof)
assert accepted['passed'] and accepted['completeF09MathematicalDispositions']
assert evidence['passed'] and evidence['completeF09MathematicalDispositions']
path = 'docs/benchmarks/mathematics-finish-rounds.json'
plan = read(path)
row = next(r for r in plan['rounds'] if r['id'] == 'F09')
assert row['status'] == 'pending', 'Run only once for this accepted checkpoint'
hours = row['planningFocusedHours']
row.update(status='checked', receipt=receipt, receiptSha256=digest(receipt), acceptanceField='completeF09MathematicalDispositions')
row.pop('executionOrdinal')
for obligation in row['executionPacket']['obligations']:
    obligation.update(status='checked', acceptedEvidence=[dict(receipt=proof, receiptSha256=digest(proof),
        acceptanceField='completeF09MathematicalDispositions', theoremNames=evidence['newProofNames'])])
pending = [r for r in plan['rounds'] if r['status'] == 'pending']
for index, r in enumerate(pending, 1): r['executionOrdinal'] = index
ledger = read('docs/benchmarks/challenge-mathematics-1-66.json')
plan.update(date='2026-11-17', remainingExecutionRounds=len(pending), acceptedChallengeIds=ledger['acceptedChallengeIds'],
    activeNextRound='F10', provisionalFocusedHours=[plan['provisionalFocusedHours'][i] - hours[i] for i in range(2)])
plan['countingRule'] = ('52 mathematical rows are accepted: 1-46 and 49-54. The contiguous prefix remains 1-46; '
    '47-48 are user-deferred. Fourteen rows and 20 execution rounds remain, with 61 pending theorem/release obligations. '
    'Next active work is F10, challenge 55; F07 remains the first unresolved round.')
plan['currentEvidence'] += (' F09 is checked: 125 exact-name/standard-axiom results, 11 new declarations, '
    'a complete arbitrary supplied-target route for 53 and conservative whole-run compression work charging both target passes. '
    'Both 52 scorers and pairwise/dynamic 54 routes retain their distinct result and failure/work contracts.')
plan['estimate'] = plan['estimate'].replace('18.75-53.5', '17.75-50.5').replace('21 pending rounds', '20 pending rounds').replace('21 rounds', '20 rounds')
plan['criticalPath'] = ('F07 (47-48) remains user-deferred. F08 (49-51) and F09 (52-54) are checked. '
    'Continue at F10 (55), then F11-F21 for 56-66, F22 errata, F23 complexity and F24-F28 fresh release. '
    'The source of conditional freshness laws and any separate native correspondence remain explicit.')
plan['executionPolicy']['roundMeaning'] = plan['executionPolicy']['roundMeaning'].replace('21 remaining', '20 remaining').replace('1-21', '1-20').replace('F07 and F09-F28', 'F07 and F10-F28').replace('17 remaining challenge rows', '14 remaining challenge rows').replace('64 pending', '61 pending')
plan['rules'] = [r.replace('at F09', 'at F10') for r in plan['rules']]
for batch in plan['executionBatches']: batch['rounds'] = [r for r in batch['rounds'] if r != 'F09']
plan['reusedEvidenceSha256'].update({receipt: digest(receipt), proof: digest(proof)})
write(path, plan)
path = 'docs/benchmarks/pure-math-execution-contracts.json'
contracts = read(path)
contracts['provisionalFocusedHours'] = plan['provisionalFocusedHours']
unit = contracts['workUnits'][0]
for key in ['focusedHours', 'baseFocusedHours']:
    unit[key] = [unit[key][i] - hours[i] for i in range(2)]
review = next(r for r in unit['orderedChallengeReview'] if r['id'] == 'D1.7')
review.update(status='checked', acceptedSubrangeIds=list(range(49, 55)),
    acceptedSubcomponentReceiptSha256={receipt: digest(receipt)}, receipt=receipt,
    receiptSha256=digest(receipt), acceptanceField='complete49To54MathematicalDispositions')
unit['inputAnchors'].append('docs/CHALLENGE_SET7_COLLISION_MATHEMATICS.md')
contracts['executionException'].update(activeNextFinishRound='F10', nextChallenge=55)
write(path, contracts)
notice = ('## Current checkpoint: F09 accepted; continue at 55 - 2026-11-17\n\n'
    'Challenges 52-54 are mathematically accepted in the complete 49-54 component: 125 audited names and 11 new theorems, '
    'including the arbitrary supplied-target 53 solver, complete whole-failure union and full work with both target passes. '
    'There are 52 accepted rows (1-46 and 49-54), 14 open rows, 20 pending execution rounds and 61 pending theorem/release obligations. '
    'Challenges 47-48 remain deferred; next active work is F10 / challenge 55. The goal is active. '
    'See [the completed proof map](CHALLENGE_SET7_COLLISION_MATHEMATICS.md). No native source was read or executed.\n\n'
    'Remaining conditional reuse allowance: 17.75-50.5 focused hours plus builds; unresolved new theorem discovery remains unestimated. '
    'Older frontier notices below are historical and do not override this checkpoint.\n\n')
for path in ['docs/PURE_MATH_NEXT.md', 'docs/PURE_MATH_ROUNDS.md', 'docs/MATHEMATICAL_GAPS.md', 'docs/REMAINING_GAPS.md']:
    text = (ROOT / path).read_text(encoding='utf8')
    first, rest = text.split('\n', 1)
    text = first + '\n\n' + notice + rest
    if path.endswith('PURE_MATH_ROUNDS.md'):
        text = text.replace('15.25–44.0', '14.25–41.0').replace('18.75-53.5', '17.75-50.5').replace('18.75–53.5', '17.75–50.5')
    (ROOT / path).write_text(text, encoding='utf8')
path = 'outputs/research/mathematics/controller-wip.json'
state = read(path)
assert state['liveOwnedProcess'] is None
state.update(planSha256=digest('docs/PURE_MATH_ROUNDS.md'), executionContractsSha256=digest('docs/benchmarks/pure-math-execution-contracts.json'),
    provisionalFocusedHours=plan['provisionalFocusedHours'], currentGoalTurnClassification='progress',
    nextConcreteAction='R10.4e.2/D1: F09 complete; continue F10 challenge 55. F07/47-48 remain user-deferred.',
    planRevision='R10.4e.2: F09 accepted, 52 mathematical rows accepted with contiguous prefix 46. Next F10/55; F07 deferred.')
state['currentF09AcceptedCheckpoint'] = dict(receipt=receipt, acceptedChallengeIds=[52, 53, 54], exactNames=125,
    newTheorems=11, nextActiveRound='F10', deferredChallengeIds=[47, 48], arbitraryTarget53Proved=True)
write(path, state)
print(json.dumps(dict(acceptedRows=52, openRows=14, nextRound='F10', remainingRounds=20, pendingObligations=61)))

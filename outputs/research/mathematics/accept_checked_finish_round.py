"""Project a checked mathematical round into the remaining-work records."""
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def write(path, value): (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


round_id, receipt_path, acceptance, proof_path, proof_acceptance, proof_map = sys.argv[1:]
receipt, proof = read(receipt_path), read(proof_path)
assert receipt['passed'] and receipt[acceptance] and not receipt['completeGoal']
assert proof['passed'] and proof[proof_acceptance] and not proof['completeGoal']
ledger = read('docs/benchmarks/challenge-mathematics-1-66.json')
assert set(receipt['acceptedChallengeIds']) <= set(ledger['acceptedChallengeIds'])
plan_path = 'docs/benchmarks/mathematics-finish-rounds.json'
plan = read(plan_path)
row = next(r for r in plan['rounds'] if r['id'] == round_id)
assert row['status'] == 'pending' and row['challenges'] == receipt['acceptedChallengeIds']
assert plan['activeNextRound'] == round_id
hours = row['planningFocusedHours']
previous_hours = plan['provisionalFocusedHours']
row.update(status='checked', receipt=receipt_path, receiptSha256=digest(receipt_path), acceptanceField=acceptance)
row.pop('executionOrdinal')
names = [n for r in receipt['mathematicalRows'] for n in r['exactTheoremNames']]
assert set(names) <= set(proof['theoremNames'])
for item in row['executionPacket']['obligations']:
    item.update(status='checked', acceptedEvidence=[dict(receipt=proof_path, receiptSha256=digest(proof_path),
        acceptanceField=proof_acceptance, theoremNames=sorted(set(names)))])
pending = [r for r in plan['rounds'] if r['status'] == 'pending']
for index, r in enumerate(pending, 1): r['executionOrdinal'] = index
deferred_ids = set(plan['deferredChallengeIds'])
def is_deferred(row):
    remaining = set(row['challenges']) - set(ledger['acceptedChallengeIds'])
    return bool(remaining) and remaining <= deferred_ids
next_round = next(r['id'] for r in pending if not is_deferred(r))
count = len(ledger['acceptedChallengeIds'])
obligations = sum(item['status'] == 'pending' for r in pending for item in r['executionPacket']['obligations'])
plan.update(date='2026-11-17', remainingExecutionRounds=len(pending), acceptedChallengeIds=ledger['acceptedChallengeIds'],
    activeNextRound=next_round, provisionalFocusedHours=[previous_hours[i] - hours[i] for i in range(2)])
plan['countingRule'] = (f'{count} mathematical rows are accepted; {66-count} remain. The contiguous prefix stays 1-46 '
    f'while 47-48 are user-deferred. {len(pending)} execution rounds and {obligations} theorem/release obligations remain. '
    f'Next active round is {next_round}, challenge {ledger["nextChallenge"]}; F07 remains the first unresolved round.')
plan['currentEvidence'] += f' {round_id} is accepted by {receipt_path}, using the exact source/name evidence in {proof_path}.'
plan['criticalPath'] = (f'F07 (47-48) remains user-deferred. Continue at {next_round}, challenge {ledger["nextChallenge"]}. '
    'All accepted rows retain their displayed mathematical domains, full failure/work contracts and exact receipt hashes; '
    'F22-F28 still own errata/complexity reconciliation and the fresh release.')
plan['executionPolicy']['roundMeaning'] = (f'There are {len(pending)} remaining full-result rounds covering {66-count} open challenge rows '
    f'and the final research/complexity/release gates. Their {obligations} pending obligations are checkpoints, '
    'not a count of chat turns. A compiler wait, helper lemma or elapsed context does not finish a round. '
    'Only F07 is deferred by explicit user instruction; no missing theorem is accepted by deferral.')
plan['estimate'] = (f'The conditional reuse/review allowance is {plan["provisionalFocusedHours"][0]:g}-'
    f'{plan["provisionalFocusedHours"][1]:g} focused hours plus builds. This is not an unconditional completion forecast: '
    'MR47 convergence and MR62 extraction require route establishment, and MR61/MR66 premise audits may expose further work. '
    'Keep their explicit risk cards and reforecast any required new theorem before acceptance.')
plan['rules'] = [rule.replace('at ' + round_id, 'at ' + next_round) for rule in plan['rules']]
for batch in plan['executionBatches']: batch['rounds'] = [r for r in batch['rounds'] if r != round_id]
plan['reusedEvidenceSha256'].update({receipt_path: digest(receipt_path), proof_path: digest(proof_path)})
write(plan_path, plan)
contracts_path = 'docs/benchmarks/pure-math-execution-contracts.json'
contracts = read(contracts_path)
unit = contracts['workUnits'][0]
assert row['ownerUnits'] == [unit['task']]
previous_unit_hours = list(unit['focusedHours'])
for key in ['focusedHours', 'baseFocusedHours']: unit[key] = [unit[key][i] - hours[i] for i in range(2)]
contracts['provisionalFocusedHours'] = plan['provisionalFocusedHours']
for review in unit['orderedChallengeReview']:
    covered = sorted(set(review['challenges']).intersection(receipt['acceptedChallengeIds']))
    if not covered: continue
    review['acceptedSubrangeIds'] = sorted(set(review.get('acceptedSubrangeIds', [])) | set(covered))
    review.setdefault('acceptedSubcomponentReceiptSha256', {})[receipt_path] = digest(receipt_path)
    if review['acceptedSubrangeIds'] == review['challenges']:
        if set(review['challenges']) <= set(receipt['acceptedChallengeIds']):
            review.update(status='checked', receipt=receipt_path, receiptSha256=digest(receipt_path), acceptanceField=acceptance)
        else:
            # Join the exact already-accepted rows. This performs no new proof
            # acceptance and never fills a missing row by inference.
            group_path = f'docs/benchmarks/challenge-prefix-{review["challenges"][0]:02}-{review["challenges"][-1]:02}.json'
            assert not (ROOT / group_path).exists()
            probability_ledger = read('docs/benchmarks/mathematical-probability-ledger.json')
            math_rows = [r for r in ledger['rows'] if r['challenge'] in review['challenges']]
            probability_rows = [r for r in probability_ledger['rows'] if r['challenge'] in review['challenges']]
            assert [r['challenge'] for r in math_rows] == [r['challenge'] for r in probability_rows] == review['challenges']
            proofs = {r['proofReceipt']: r['proofReceiptSha256'] for r in math_rows}
            sources = {}
            for path, expected in proofs.items():
                assert digest(path) == expected
                for source, pin in read(path)['sourceSha256'].items():
                    assert source not in sources or sources[source] == pin
                    sources[source] = pin
            group = dict(passed=True, pureMathematicsOnly=True, requiredChallengeIds=list(range(1,67)),
                acceptedChallengeIds=review['challenges'], mathematicalRows=math_rows, probabilityRows=probability_rows,
                completeMathematicalDispositions=True, acceptedSourceNameReceiptSha256=proofs, sourceSha256=sources,
                nativeRouteSourceSha256={}, retainedEvidenceSha256=dict(review['acceptedSubcomponentReceiptSha256']),
                completeMathematics=False, completeGoal=False, nativeCodeChanged=False, nativeCodeExecuted=False)
            write(group_path, group)
            review.update(status='checked', receipt=group_path, receiptSha256=digest(group_path), acceptanceField='completeMathematicalDispositions')
for hotspot in unit['advancedMathematicalChecks']:
    if hotspot['challenge'] in receipt['acceptedChallengeIds']:
        hotspot.update(status='checked', receipt=receipt_path, receiptSha256=digest(receipt_path), acceptanceField=acceptance)
unit['inputAnchors'].append(proof_map)
contracts['executionException'].update(activeNextFinishRound=next_round, nextChallenge=ledger['nextChallenge'])
write(contracts_path, contracts)
notice = (f'## Current checkpoint: {round_id} accepted - 2026-11-17\n\n'
    f'{count} mathematical challenge rows are accepted; {66-count} remain. '
    f'Challenges 47-48 remain deferred; next active work is {next_round}, challenge {ledger["nextChallenge"]}. '
    f'The plan has {len(pending)} pending execution rounds and {obligations} pending theorem/release obligations. '
    f'See [the accepted result]({Path(proof_map).name}). The goal is active; no native source was read or executed. '
    'Earlier notices below are historical.\n\n')
for path in ['docs/PURE_MATH_NEXT.md', 'docs/PURE_MATH_ROUNDS.md', 'docs/MATHEMATICAL_GAPS.md', 'docs/REMAINING_GAPS.md']:
    text = (ROOT / path).read_text(encoding='utf8')
    first, rest = text.split('\n', 1)
    text = first + '\n\n' + notice + rest
    if path.endswith('PURE_MATH_ROUNDS.md'):
        before = f'{previous_unit_hours[0]+0.5:g}–{previous_unit_hours[1]+1.5:g}'
        after = f'{unit["focusedHours"][0]+0.5:g}–{unit["focusedHours"][1]+1.5:g}'
        text = text.replace(before, after)
        for separator in ['-', '–']:
            old = separator.join(f'{x:g}' for x in previous_hours)
            new = separator.join(f'{x:g}' for x in plan['provisionalFocusedHours'])
            text = text.replace(old, new)
    (ROOT / path).write_text(text, encoding='utf8')
state_path = 'outputs/research/mathematics/controller-wip.json'
state = read(state_path)
assert state['liveOwnedProcess'] is None
state.update(planSha256=digest('docs/PURE_MATH_ROUNDS.md'), executionContractsSha256=digest(contracts_path),
    provisionalFocusedHours=plan['provisionalFocusedHours'], currentGoalTurnClassification='progress',
    nextConcreteAction=f'R10.4e.2/D1: {round_id} accepted; continue {next_round}, challenge {ledger["nextChallenge"]}; F07/47-48 remain deferred.',
    planRevision=f'R10.4e.2: {count} mathematical rows accepted. Next {next_round}; F07 is user-deferred.')
state['currentAcceptedFinishRoundCheckpoint'] = dict(round=round_id, receipt=receipt_path,
    acceptedChallengeIds=receipt['acceptedChallengeIds'], nextRound=next_round, nextChallenge=ledger['nextChallenge'])
write(state_path, state)
print(json.dumps(dict(acceptedRows=count, pendingRows=66-count, pendingRounds=len(pending),
                      pendingObligations=obligations, nextRound=next_round)))

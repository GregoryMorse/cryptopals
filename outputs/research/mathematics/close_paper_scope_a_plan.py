"""Advance the authoritative mathematics plan after the checked P1-P15 exit."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT=Path(__file__).resolve().parents[3]


def put(path,text):
    (ROOT/path).write_text(text,encoding='utf8')


receipt_path='docs/benchmarks/paper-scope-p1-p15.json'
r=json.loads((ROOT/receipt_path).read_text(encoding='utf8'))
assert r['passed'] and r['completeR104a'] and not r['completeGoal']
state_path='outputs/research/mathematics/controller-wip.json'
state=json.loads((ROOT/state_path).read_text(encoding='utf8'))
assert state['nextExecutionRound']=='R10.4a' and state['liveOwnedProcess'] is None
path='docs/PURE_MATH_ROUNDS.md'
plan=(ROOT/path).read_text(encoding='utf8')
start,end=plan.index('### R10.4a '),plan.index('### R10.4b ')
card=plan[start:end]
history_path='docs/PURE_MATH_ROUNDS_HISTORY.md'
history=(ROOT/history_path).read_text(encoding='utf8')
assert '### R10.4a ' not in history
put(history_path,history.rstrip()+'\n\n## Closed P1-P15 audit - 2026-11-14\n\n'
    'The original card below now passes in the 62-bundle / 187-name\n'
    '[accepted scope manifest](benchmarks/paper-scope-p1-p15.json).\n'
    'All statements retain their exact domains and explicit probability laws.\n\n'+card.rstrip()+'\n')
plan=plan[:start]+'''## Closed R10.4a: P1-P15 mathematical scope

The [accepted work map](PAPER_SCOPE_P1_P15_WORK.md) and
[scope receipt](benchmarks/paper-scope-p1-p15.json) map all fifteen required
subsets to 62 result bundles / 187 exact names. All names pass fresh
partitioned standard-axiom queries, totaling 89.634 compiler seconds.
Sixty-one selected mathematical sources and their 245-source project
closure reuse exact-hash checked component builds; 59 native source
references were inspected without execution. Protected challenge-57 source
interpretation, conditional source/tag laws and broader host recovery
budgets remain explicit. This is not all-paper or full-goal completion.

Retire only this card's 0.75-1.5-hour allowance. Ten rounds / 32 work units /
6.5-14.5 provisional focused hours plus builds remain. Next: R10.4b.1.
The complete closed card is retained in the planning history.

'''+plan[end:]
plan=re.sub(r'^\| R10\.4a \|.*\n','',plan,flags=re.M)
plan=plan.replace('after the complete compression-beam acceptance gate and remaining-work reconciliation.',
    'after the accepted P1-P15 mathematical scope audit and remaining-work reconciliation.')
plan=plan.replace('**11 execution rounds remain, in two milestones: R10 -> R11.**',
    '**10 execution rounds remain, in two milestones: R10 -> R11.**')
plan=plan.replace('**R0-R9, R10.1-R10.3 and both P15 repairs are source-closed. Next: R10.4a.**\nThe complete 267-name compression gate is checked. Finish the fifteen-ID\npaper manifest, reusing the checked MT-observation and integer-Newton\nrepairs and retained P1-P14 domain review. The',
    '**R0-R9, R10.1-R10.3, both P15 repairs and R10.4a are source-closed. Next: R10.4b.**\nThe complete P1-P15 manifest is accepted with 62 result bundles and 187\nexact checked names. Continue the remaining 28 paper entries in their\nfixed order, preserving the accepted domains and conditional laws. The')
plan=plan.replace('The fixed base inventory was 30 acceptance exits; eleven base exits remain.',
    'The fixed base inventory was 30 acceptance exits; ten base exits remain.')
plan=plan.replace('eleven-card allowance is **7.25-16 focused hours plus build waits**. Closing\nR10.4a2 retires only its 2-4-hour allowance;',
    'ten-card allowance is **6.5-14.5 focused hours plus build waits**. Closing\nR10.4a retires only its 0.75-1.5-hour allowance;')
plan=plan.replace('These are **11 acceptance rounds, not 11 short agent turns**.',
    'These are **10 acceptance rounds, not 10 short agent turns**.')
plan=plan.replace("repairs are checked. Complete R10.4a's fifteen-ID manifest using the retained\ndraft and checked MT/actual-Newton repairs. Then finish the next round in",
    "repairs and the P1-P15 manifest are checked. Complete R10.4b's nine-ID\nmanifest, beginning at P16-P18, and retain all accepted law/domain distinctions. Finish the next round in")
plan=re.sub(r'^\| \*\*Total\*\* \|.*$',
    '| **Total** | **6.5–14.5 plus build waits** | P1-P15 accepted; next forecast review at R10.5 |',plan,flags=re.M)
plan=plan.replace('**35 ordered work units inside 11 acceptance rounds**',
    '**32 ordered work units inside 10 acceptance rounds**')
plan=plan.replace('**11 rounds / 35 work units / 7.25-16\nprovisional focused hours plus build waits**',
    '**10 rounds / 32 work units / 6.5-14.5\nprovisional focused hours plus build waits**')
plan=plan.replace('The latest accepted exit leaves', 'The latest accepted P1-P15 exit leaves')
plan=plan.replace('Eleven rounds\nand 35 work units remain. The original full card is in the planning history.',
    'The original\nfull card is retained in the planning history; current remaining counts are above.')
plan=plan.replace('**11 remain in two\nmilestones**', '**10 remain in two\nmilestones**')
plan=plan.replace('with both additional P15 repairs now closed.',
    'with both additional P15 repairs and the P1-P15 paper audit now closed.')
plan=plan.replace('precisely scoped round, making 12 remaining', 'precisely scoped round, making 11 remaining')
put(path,plan)

notice='''## Current P1-P15 mathematics exit and remaining plan - 2026-11-14

**R10.4a is accepted:** the [work map](PAPER_SCOPE_P1_P15_WORK.md) and
[manifest](benchmarks/paper-scope-p1-p15.json) cover all fifteen scoped
papers, 62 result bundles and 187 exact checked names. The audit pins
61 selected mathematical sources, their 245-source closure and 59 native
source references. Fresh partitioned standard-axiom queries total 89.634
compiler seconds; recorded smaller-cap failures justify the larger caps.
No native source was changed or executed; protected paths remain untouched.

**10 acceptance rounds / 32 ordered work units remain. Next: R10.4b.1.**
The [authoritative plan](PURE_MATH_ROUNDS.md) supplies exact tasks, inputs,
dependencies, exit evidence and resume/commit boundaries for every round.
The provisional remaining allowance is **6.5-14.5 focused hours plus builds**,
retiring only this accepted card's 0.75-1.5-hour allowance. Newly found
required mathematics gets an explicit contract/count/forecast amendment.

The timing and tag laws remain conditional. Language/seed/dictionary
identifiability and generic finite-execution premises remain visible;
the two padding-oracle completion budgets are fixture-specific. Kelsey's
source link and Vaudenay's zero-exponent qualification are documented.
R10.4b-e, A6e.2, final publication and the whole 1-66 goal remain open.
Published combined baseline stays 8,691. Pure mathematics only. Earlier
notices below are historical.

'''
for name in ['MATHEMATICAL_GAPS','REMAINING_GAPS','SCHOOF_COUNTER_COST_GAPS',
             'RESEARCH_PAPERS','FORMALIZATION_STATUS','PROOF_COVERAGE','RELIABILITY']:
    path='docs/'+name+'.md'
    text=(ROOT/path).read_text(encoding='utf8')
    text,count=re.subn(r'^## Current .*?(?=^## |\Z)',notice,text,count=1,flags=re.M|re.S)
    assert count==1,path
    put(path,text)

put('docs/PURE_MATH_NEXT.md','''# Remaining pure mathematics

**Current round: R10.4b. Next task: R10.4b.1. Ten acceptance rounds and
32 ordered work units remain.** Follow the [ordered cards](PURE_MATH_ROUNDS.md).

## Latest accepted exit

The [P1-P15 audit](PAPER_SCOPE_P1_P15_WORK.md) passes all fifteen required
scopes, 62 result bundles and 187 exact-name standard-axiom reports. It pins
61 selected mathematical sources and their 245-source project closure,
with 59 native source references and all protected paths untouched.
Queries total 89.634 compiler seconds. Eight use 2048 MiB OS caps, four
3072 MiB and three 4096 MiB after retained smaller-cap failures. Source
checks are reused by exact hash; R11 still owns the fresh combined build.

## Next steps, in order

1. **R10.4b.1:** audit P16-P18, reusing existing collision/expansion/herding
   and complexity/probability mathematics. Match required paper results to
   exact endpoints, manual routes, laws and failure/exhaustion events.
2. **R10.4b.2:** audit Wang/Naito P19-P20, including corrected conditions,
   modification paths, interference, worked examples and exact trial laws.
3. **R10.4b.3:** audit P21-P24 and the accepted conditional RC4 treatment.
   Preserve explicit empirical distribution hypotheses and both false
   rejection and surviving-wrong-candidate events. No exhaustive run.
4. **R10.4b.4:** validate and commit the complete nine-ID manifest; required
   missing pure mathematics keeps this round open.
5. Continue the remaining paper, reliability/errata, A6e.2 and R11 rounds
   exactly in register order. Every task has stop evidence and a saved
   resume/commit boundary in the detailed plan.

| Milestone | Remaining rounds | Required exit |
| --- | ---: | --- |
| R10 | 5 | Three paper manifests, full probability/errata reconciliation and A6e.2 |
| R11 | 5 | Registration, preflight, fresh build, release and exact handoff |

The remaining estimate is **6.5-14.5 focused hours plus build waits**,
assuming reuse of existing proofs. It is not an upper bound on newly
evidenced mathematics. Forecast the final deduplicated build at R10.5/R11.1.
Published baseline stays 8,691 and the complete goal remains active.

```text
python -X utf8 outputs/research/mathematics/checkpoint_paper_scope_p1_p15.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```

One owned local compiler; OS-enforced 2048 MiB first, preserved failures
before justified larger retries. Never edit queued sources/imports. No
protected-file import/execution, global runner, exhaustive RC4 or unapproved
export. Conditional laws and native interpretation remain explicit.
''')

state['executionRoundIds'].remove('R10.4a')
state['executionWorkUnitsByRound'].pop('R10.4a')
state['completedR10ExecutionRounds'].append('R10.4a')
state.update(recordedAtUtc=datetime.now(UTC).isoformat(),completeR104a=True,
    nextPacket='R10.4b',nextExecutionRound='R10.4b',nextExecutionTask='R10.4b.1',
    remainingExecutionRounds=10,unfinishedPackets=10,remainingExecutionWorkUnits=32,
    provisionalFocusedHours=[6.5,14.5],currentReceipt=receipt_path,
    currentProofMap='docs/PAPER_SCOPE_P1_P15_WORK.md',
    planSha256=sha256((ROOT/'docs/PURE_MATH_ROUNDS.md').read_bytes()).hexdigest(),
    currentGoalTurnClassification='progress',previousGoalTurnClassification='progress')
put(state_path,json.dumps(state,indent=2)+'\n')
print(json.dumps(dict(closed='R10.4a',next='R10.4b.1',rounds=10,workUnits=32,focusedHours=[6.5,14.5])))

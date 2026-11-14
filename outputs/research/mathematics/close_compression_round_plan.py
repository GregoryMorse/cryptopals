"""Reconcile the ordered mathematics plan only after the full compression gate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def put(path, text):
    (ROOT / path).write_text(text, encoding='utf8')


receipt_path = 'docs/benchmarks/compression-beam-source-checkpoint.json'
receipt = read(receipt_path)
assert receipt['passed'] and receipt['completeR104a2'] and not receipt['completeGoal']
assert receipt['theorems'] == 267 and len(receipt['modules']) == 134
state_path = 'outputs/research/mathematics/controller-wip.json'
state = read(state_path)
assert state['liveOwnedProcess'] is None
assert state['nextExecutionRound'] == 'R10.4a2'
for path, digest in receipt['reservedSourceSha256'].items():
    assert sha256((ROOT/path).read_bytes()).hexdigest() == digest, path

plan_path = 'docs/PURE_MATH_ROUNDS.md'
plan = (ROOT / plan_path).read_text(encoding='utf8')
start = plan.index('### R10.4a2 ')
end = plan.index('### R10.4a ', start)
card = plan[start:end]
history_path = 'docs/PURE_MATH_ROUNDS_HISTORY.md'
history = (ROOT/history_path).read_text(encoding='utf8')
assert '### R10.4a2 ' not in history
put(history_path, history.rstrip() + '\n\n## Closed compression-beam repair - 2026-11-14\n\n'
    'The following card is retained as its original acceptance contract. Its\n'
    'component/remaining-work notes are historical. The complete round now\n'
    'passes the 267-name, 134-module full receipt; all 44 admission stages\n'
    'and 2,860 structural conditions are kernel checked. See the current\n'
    '[work map](COMPRESSION_BEAM_WORK.md) and full receipt for exact scope.\n\n' + card)
plan = plan[:start] + plan[end:]
plan = re.sub(r'^\| R10\.4a2 \|.*\n', '', plan, flags=re.M)
plan = plan.replace('Updated 2026-11-14 after the 110-name source-derived compression checkpoint and complete remaining-work review.',
    'Updated 2026-11-14 after the complete compression-beam acceptance gate and remaining-work reconciliation.')
plan = plan.replace('**12 execution rounds remain, in two milestones: R10 -> R11.**',
    '**11 execution rounds remain, in two milestones: R10 -> R11.**')
old = "**R0-R9 and R10.1-R10.3 are source-closed. Next: R10.4a2.** R10.4a's\npaper audit remains open; its actual-codec repair is now checked and the\nbounded-beam repair remains. Preserve the inspected P1-P14 work. The"
new = "**R0-R9, R10.1-R10.3 and both P15 repairs are source-closed. Next: R10.4a.**\nThe complete 267-name compression gate is checked. Finish the fifteen-ID\npaper manifest, reusing the checked MT-observation and integer-Newton\nrepairs and retained P1-P14 domain review. The"
assert old in plan
plan = plan.replace(old, new)
plan = plan.replace('P15 codec/beam repairs and any precisely evidenced required paper omissions; both supported complexity witnesses are checked',
    'Result-level paper scope/domain mapping and any precisely evidenced required mathematical omissions; both complexity witnesses and P15 repairs are checked')
start = plan.index('The fixed base inventory was 30 acceptance exits;')
end = plan.index('The complete [R10.1 arithmetic checkpoint]', start)
plan = plan[:start] + '''The fixed base inventory was 30 acceptance exits; eleven base exits remain.
Both additional P15 repair exits now pass. C2 remains inactive. The retained
eleven-card allowance is **7.25-16 focused hours plus build waits**. Closing
R10.4a2 retires only its 2-4-hour allowance; this is a remaining-work
forecast, not measured past effort or a completion-date promise. Review
again at R10.5 or immediately after an evidenced missing statement. Every
new omission needs its exact contract, dependency, affected gate, bounded
repair and explicit count/forecast revision. Theorem counts and unequal
round counts are not percentages complete.

''' + plan[end:]
plan = plan.replace('| Actual manual LZSS, bounded beam selection and explicit ambiguity/failure conditions | R10.4a1–R10.4a2 | Source-matching mathematical programs, cache/overlap/selection invariants, exact completion domain and checked named endpoints. These repair P15 before its scope can close. |',
    '| Actual manual LZSS, bounded beam selection and explicit ambiguity/failure conditions | R10.4a1–R10.4a2, closed | Reuse both exact-source receipts. P15 scope/domain/route reconciliation remains in R10.4a; the certified domain does not imply universal identifiability. |')
plan = plan.replace('The current gate is the remaining P15 beam repair and every required\npaper subset, followed by the final combined publication.',
    'The current gate is every required paper subset and probability/errata\ncomposition, followed by the final combined publication.')
plan = plan.replace('These are **12 acceptance rounds, not 12 short agent turns**.',
    'These are **11 acceptance rounds, not 11 short agent turns**.')
start = plan.index('**Execution priority:**')
end = plan.index('| Round | Focused hours allowed', start)
plan = plan[:start] + '''**Execution priority:** all curve mathematics through R10.3 and both P15
repairs are checked. Complete R10.4a's fifteen-ID manifest using the retained
draft and checked MT/actual-Newton repairs. Then finish the next round in
register order without routine confirmation. A helper or compiler invocation
is progress; complete its parent acceptance check before advancing. Keep one
active mathematical frontier and one owned local compiler. Use waits for
independent inspection; never edit queued sources or their imports.

The allowances below cover focused proof/edit/audit work and assume reuse
of existing proofs. They exclude build waits, inactive C2 and newly evidenced
required mathematics. Record actual failures and compiler time separately.
No exhaustive RC4 or expensive literal replay is scheduled.

''' + plan[end:]
plan = re.sub(r'^\| \*\*Total\*\* \|.*$',
    '| **Total** | **7.25–16 plus build waits** | Both P15 repairs closed; next forecast review at R10.5 |', plan, flags=re.M)
start = plan.index('There are **40 ordered work units')
end = plan.index('At every round exit report', start)
plan = plan[:start] + '''There are **35 ordered work units inside 11 acceptance rounds**. Every
worksheet has ordered task IDs, exact stop evidence, a resume boundary and
a commit boundary. The four paper rounds additionally have 43 result-level
rows. Work units are bounded checkpoints within substantial acceptance
rounds. Complete consecutive accepted rounds in sustained sessions.

| Wait | Evidence and planning rule |
| --- | --- |
| Completed suffix admission sweep | All 44 stages and 2,860 alignment conditions pass locally with an OS-enforced 2048 MiB cap. Exact module times and peaks are retained in the full receipt. There is no pending suffix build. |
| Optional prepared remote snapshot | No upload occurred and none is needed to close the completed local gate. Do not launch duplicate work or infer export permission from earlier unrelated approvals. |
| Final fresh combined source build | Forecast at R10.5/R11.1 from the deduplicated dependency graph and retained module times. Build duration remains unmeasured; include uncovered modules and justified memory retries separately. |

Prefer 2048 MiB and enforce the Windows OS budget as well as Lean's internal
flag. Retain exact memory-limit failures before justified larger retries.
The full compression query and final source records state their actual caps.
An observation timeout is not process termination.

''' + plan[end:]
plan = plan.replace('Reforecast after R10.4a2 and R10.5, or', 'Reforecast at R10.5, or')
start = plan.index('The R10.3 forecast review left')
end = plan.index('Keep field bits,', start)
plan = plan[:start] + '''The P15 audit found two required implementation-mathematics gaps and
introduced explicit codec/beam repair cards. Both now pass: 70 codec names,
then the complete 267-name beam package. The source-derived route proves
actual score inequalities, certificate acceptance and full recovery without
assuming cached profile lengths or prefix survival. The checked eight-name
MT observation bridge and nineteen-name integer-Newton package also repair
required P3/P10/P11 mapping gaps within the existing paper work units.

The latest accepted exit leaves **11 rounds / 35 work units / 7.25-16
provisional focused hours plus build waits**. Active historical development
was not measured. The full compression receipt reuses exact-hash component
source checks and performs a fresh combined axiom query; R11 still owns the
fresh combined source build and final deduplicated publication.

''' + plan[end:]
plan = plan.replace('12 rounds / 9.25-20 provisional focused hours plus builds remain. Published\ncombined baseline remains 8,691; R11 remains the fresh combined audit.\nThe complete closed card is in the planning history. Next: R10.4a2.',
    'This closed card is retained in the planning history. Its subsequent beam\nrepair is now also closed below. Published baseline remains 8,691.')
closure = f'''## Closed R10.4a2: complete actual-compressor recovery

The [full compression work map](COMPRESSION_BEAM_WORK.md) and
[acceptance receipt](benchmarks/compression-beam-source-checkpoint.json)
check **267 distinct public names in 134 mathematical modules**, plus 18
unchanged prerequisites. All 44 suffix stages / 2,860 alignment conditions
are kernel checked. Actual compressor profiles imply strict complete scores,
every singleton prefix, full certificate acceptance and both-channel recovery
on the stated teaching domain. Cached lengths and prefix survival are not
premises. Generic ties, rejection and native tie-order interpretation remain
explicit. The wrong-or-none event is empty on this deterministic domain.

Retained exact-hash source checks total {receipt['sourceCompilerSeconds']:.3f} compiler
seconds; the fresh full standard-axiom query takes {receipt['exactNameAxiomQuery']['seconds']:.3f}
seconds. Exact caps, peaks and failures are in the receipt. This closes the
repair, not R10.4a, A6e.2, all mathematics or the whole goal. Eleven rounds
and 35 work units remain. The original full card is in the planning history.

'''
plan = plan.replace('### R10.4a — papers', closure + '### R10.4a — papers', 1)
anchor = '**Input anchors:** `docs/RESEARCH_PAPERS.md`, `docs/FOUNDATIONAL_PAPER_WORK.md`'
plan = plan.replace(anchor, '**Input anchors:** `docs/MT_CLONE_OBSERVATION_WORK.md`, `docs/INTEGER_NEWTON_ROOT_WORK.md`, `docs/COMPRESSION_BEAM_WORK.md`, `docs/benchmarks/compression-beam-source-checkpoint.json`, `outputs/research/mathematics/paper-scope-p1-p15-result-draft.json`, `docs/RESEARCH_PAPERS.md`, `docs/FOUNDATIONAL_PAPER_WORK.md`', 1)
plan = plan.replace('The initial base schedule was 30 execution rounds; **12 remain in two\nmilestones**',
    'The initial base schedule was 30 execution rounds; **11 remain in two\nmilestones**')
plan = plan.replace('including the remaining one of two added P15 repairs.',
    'with both additional P15 repairs now closed.')
plan = plan.replace('precisely scoped round, making 13 remaining', 'precisely scoped round, making 12 remaining')
put(plan_path, plan)

notice = '''## Current complete compression exit and remaining plan - 2026-11-14

**R10.4a2 is source-closed:** the [full compression work map](COMPRESSION_BEAM_WORK.md)
and [receipt](benchmarks/compression-beam-source-checkpoint.json) check 267 exact
names in 134 modules, all 44 suffix stages and 2,860 structural conditions.
The actual manual compressor implies full scores, all prefixes, accepted
certificate and both-channel recovery on the stated certified domain.
Cached profile lengths and assumed prefix survival are not premises.
The deterministic wrong-or-none event is empty there. Generic ambiguity,
rejection and native tie-order interpretation remain explicit.

**11 acceptance rounds / 35 ordered work units remain. Next: R10.4a.1.**
The [authoritative plan](PURE_MATH_ROUNDS.md) provides ordered tasks, input
anchors, exact exit checks, resume/commit rules and the 43 paper-result
worklist. The remaining provisional allowance is **7.25-16 focused hours
plus build waits**; this retires only the closed repair's 2-4-hour allowance.
Forecast the fresh combined build from its deduplicated graph at R10.5/R11.1.
Required new omissions get exact contracts and explicit count revisions.

Reuse the checked [MT observation bridge](MT_CLONE_OBSERVATION_WORK.md) and
[actual integer-Newton roots](INTEGER_NEWTON_ROOT_WORK.md) for P3/P10/P11.
The fifteen-ID paper manifest, other paper/probability/errata rounds, A6e.2
and R11 publication remain open. Published combined baseline stays 8,691.
Pure mathematics only; all six delegated paths are untouched. Earlier
notices below are historical, and the full 1-66 goal remains active.

'''
for name in ['MATHEMATICAL_GAPS','REMAINING_GAPS','SCHOOF_COUNTER_COST_GAPS',
             'RESEARCH_PAPERS','FORMALIZATION_STATUS','PROOF_COVERAGE','RELIABILITY']:
    path = 'docs/'+name+'.md'
    text = (ROOT/path).read_text(encoding='utf8')
    text = re.sub(r'^## Current ', '## Historical ', text, flags=re.M)
    first,rest = text.split('\n',1)
    put(path, first+'\n\n'+notice+rest.lstrip())

next_text = '''# Remaining pure mathematics

**Current round: R10.4a. Next task: R10.4a.1. Eleven acceptance rounds and
35 ordered work units remain.** Follow the [detailed plan](PURE_MATH_ROUNDS.md).

## Completed gate

The [full compression package](COMPRESSION_BEAM_WORK.md) passes 267 exact
names in 134 modules, plus 18 unchanged prerequisites. All 44 suffix stages
and 2,860 alignment conditions pass kernel checks. Actual compressor scores
give every singleton prefix, accepted full certificate and recovery in both
length channels without cached-length or prefix-survival assumptions.
The deterministic wrong-or-none event is empty on the certified domain.
General ties/failures and native reference tie-order interpretation remain
explicit. R10.4a2 is closed; the complete goal remains active.

## Next steps, in order

1. **R10.4a.1:** finish P1-P8 result/domain/manual-route mappings. Reuse the
   foundational receipt, retained unaccepted draft and checked eight-name
   [MT observation bridge](MT_CLONE_OBSERVATION_WORK.md).
2. **R10.4a.2:** finish P9-P15. Reuse the nineteen-name
   [actual Newton-root construction](INTEGER_NEWTON_ROOT_WORK.md) and full
   compression receipt; inspect nonunits, interval endpoints and exact
   execution-versus-fixture claims. Do not promote a fixture to a universal
   termination theorem.
3. **R10.4a.3:** accept only a complete fifteen-ID result manifest with exact
   paper version/section, manual route, theorem/receipt, domain, law and
   erratum disposition. Required unproved mathematics keeps the row open.
4. Continue R10.4b-d's other 28 paper entries, R10.4e's 43-paper/66-challenge
   probability and errata reconciliation, and R10.5's A6e.2 acceptance.
5. Execute R11.1-5: register, preflight, fresh combined source/axiom build,
   release pins and exact mathematical/delegated handoff.

| Milestone | Remaining rounds | Required exit |
| --- | ---: | --- |
| R10 | 6 | Four paper manifests, complete reliability/errata reconciliation and A6e.2 |
| R11 | 5 | Registration, preflight, fresh build, release and handoff |

The provisional allowance is **7.25-16 focused hours plus build waits**.
Every round has an ordered worksheet and exact acceptance/commit boundary.
Build time is separate; forecast the final deduplicated graph at R10.5/R11.1.
These estimates assume reuse of existing proofs and are not upper bounds
on newly discovered required mathematics. Published baseline stays 8,691.

```text
python -X utf8 outputs/research/mathematics/checkpoint_compression_full_round.py verify
python -X utf8 outputs/research/mathematics/checkpoint_mt_clone_observation.py verify
python -X utf8 outputs/research/mathematics/checkpoint_integer_newton.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```

One owned local compiler. Start with OS-enforced 2048 MiB, retain exact
failures before larger retries, and never edit compiling/queued imports.
No protected-file import/execution, global runner, exhaustive RC4 or
unapproved export. No pending suffix compiler or upload is needed.
'''
put('docs/PURE_MATH_NEXT.md', next_text)

state['completeR104a2'] = True
state['completedR10ExecutionRounds'].append('R10.4a2')
state['executionRoundIds'].remove('R10.4a2')
state['executionWorkUnitsByRound'].pop('R10.4a2')
state.update(recordedAtUtc=datetime.now(UTC).isoformat(), nextPacket='R10.4a',
    nextExecutionRound='R10.4a', nextExecutionTask='R10.4a.1',
    remainingExecutionRounds=11, unfinishedPackets=11, remainingExecutionWorkUnits=35,
    provisionalFocusedHours=[7.25,16], currentReceipt=receipt_path,
    currentProofMap='docs/COMPRESSION_BEAM_WORK.md',
    planSha256=sha256((ROOT/plan_path).read_bytes()).hexdigest(),
    preparedCompressionFullGate=dict(preparedOnly=False,passed=True,completeR104a2=True,receipt=receipt_path),
    activeCompressionAdmissionSweep=dict(state='complete',checkedStages=44,
        completionReceipt='outputs/research/mathematics/compression-admissions-local-complete.json',
        ownedProcessLive=False),
    currentGoalTurnClassification='progress',previousGoalTurnClassification='progress')
put(state_path, json.dumps(state,indent=2)+'\n')
put('outputs/research/mathematics/compression-full-gate-dispatch.md',
    '# Completed compression gate\n\nThe full round passes. No suffix compiler is live.\n'
    'Receipt: `docs/benchmarks/compression-beam-source-checkpoint.json`.\n'
    '267 names / 134 modules / 44 stages / 2,860 structural conditions.\n'
    'Next: R10.4a.1 in `docs/PURE_MATH_NEXT.md`. Reuse all checked components.\n'
    'No remote upload occurred or is needed. Keep the complete goal active.\n')
print(json.dumps(dict(reconciled=True,nextExecutionTask='R10.4a.1',rounds=11,workUnits=35,focusedHours=[7.25,16])))

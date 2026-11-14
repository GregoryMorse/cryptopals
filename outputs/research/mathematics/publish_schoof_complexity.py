"""Publish the accepted R10.2 exit and advance its finite mathematical plan."""
from pathlib import Path
from datetime import UTC, datetime
from hashlib import sha256
import json
import re

root = Path(__file__).resolve().parents[3]
receipt_path = 'docs/benchmarks/schoof-complexity-source-checkpoint.json'
r = json.loads((root / receipt_path).read_text(encoding='utf8'))
assert r['passed'] and r['completeR102'] and r['theorems'] == 28
changes = {}
p = root / 'docs/PURE_MATH_ROUNDS.md'
s = p.read_text(encoding='utf8')
card = s.split('### R10.2 — classical Schoof complexity\n', 1)[1].split('### R10.3 —', 1)[0]
closed = '''## Closed R10.2: classical asymptotic and cardinality

The [complete package](SCHOOF_COMPLEXITY_WORK.md) and
[receipt](benchmarks/schoof-complexity-source-checkpoint.json) pass **28 exact
names in three modules**, with a fresh standard-axiom query and 2,722
unchanged prerequisite pins. The actual original report's complete work
has a degree-14 bound in its full signed-input radius, and a field-width
specialization only under canonical coefficient widths and bounded public
settings. The same report's cardinality theorem retains actual admission,
prime-field, sampler-shape and native-domain premises.

Source checks have zero diagnostics: two endpoints at 2048 MiB and 26 at
3072 MiB. The full name query passes at 3072 MiB in 40.218 seconds. Larger
initial full-curve caps reuse the pinned unchanged import baseline; exact
development failures/warnings are retained. The degree-14 majorant is
conservative; it does not certify Schoof's ninth-power paper bound. No
native code changed or ran; R11 remains the fresh combined source build.
The full work card is retained in the planning history. Next is R10.3.

'''
s = s.replace('### R10.2 — classical Schoof complexity\n' + card, closed, 1)
s = s.replace('Updated 2026-11-14 after the complete R10.1 arithmetic-model exit.',
              'Updated 2026-11-14 after the complete R10.2 classical-complexity exit.')
s = s.replace('**13 execution rounds remain', '**12 execution rounds remain')
s = s.replace('**R0-R9 and R10.1 are source-closed. Next: R10.2.**',
              '**R0-R9 and R10.1-R10.2 are source-closed. Next: R10.3.**')
s = s.replace('30 acceptance exits; 13 are open', '30 acceptance exits; 12 are open')
s = s.replace('9.25-20', '8.25-18').replace('9.25–20', '8.25–18')
s = s.replace('Closing R10.1 retires its last 2-4-hour allowance.',
              'Closing R10.2 retires its 1-2-hour allowance.')
s = s.replace('model gate. R10.2-R10.3 still export the actual asymptotic/cardinality\n'
              'compositions and compare implemented arithmetic with the paper claims.',
              'model gate. R10.2 now exports the complete classical asymptotic/cardinality\n'
              'composition. R10.3 must do the same for the SEA controller and compare\n'
              'implemented arithmetic with the paper claims.')
s = s.replace('| Both supported asymptotic bounds; reuse closed R10.1 | R10.2–R10.3 | Actual-entry asymptotic/cardinality exports and arithmetic-model comparison. |',
              '| Remaining SEA asymptotic; reuse closed R10.1-R10.2 | R10.3 | Actual-controller asymptotic/cardinality export and arithmetic-model comparison. |')
s = re.sub(r'^\| R10\.2 \|.*\n', '', s, flags=re.M)
s = s.replace('**13 acceptance rounds, not 13 short agent turns**',
              '**12 acceptance rounds, not 12 short agent turns**')
s = s.replace("**Execution priority:** R10.1 is checked. Finish R10.2's complete classical\n"
              "asymptotic/cardinality package, then R10.3's deterministic controller bound\n"
              'and separate faster-claim table.',
              "**Execution priority:** R10.1-R10.2 are checked. Finish R10.3's complete\n"
              'deterministic controller asymptotic/cardinality package and the separate\n'
              'faster-claim table.')
s = s.replace('Closed R10.1 retires 2–4 hours', 'Closed R10.2 retires 1–2 hours')
a = s.index('The previous 11.25-24-hour allowance')
b = s.index('Keep field bits, raw signed height', a)
s = s[:a] + '''R10.2 now passes 28 exact names in three modules with a fresh full
standard-axiom query. The actual signed/canonical cardinality and complete
work bounds are paired; source caps and development evidence are retained.
Retiring only its completed 1-2-hour allowance from 9.25-20 leaves **12
rounds / 8.25-18 provisional focused hours plus build waits**: seven R10
and five R11. No measured historical active time or combined fresh source
rebuild is claimed. Review at R10.3 and R10.5. Required new mathematics
needs an exact statement and an explicit repair/count/forecast revision.

''' + s[b:]
s = s.replace('Next is R10.2, with all subsequent contracts below unchanged.',
              'R10.2 is also closed below; next is R10.3.')
s = s.replace('**13 remain in two\nmilestones**', '**12 remain in two\nmilestones**')
s = s.replace('the complete R9 milestone and R10.1. C1', 'the complete R9 milestone and R10.1-R10.2. C1')
s = s.replace('making 14 remaining', 'making 13 remaining')
changes[p] = s
h = root / 'docs/PURE_MATH_ROUNDS_HISTORY.md'
hist = h.read_text(encoding='utf8').replace('Archived through R10.1', 'Archived through R10.2', 1)
hist = hist.replace('current 13-round plan', 'current 12-round plan', 1)
hist += ('\n\n## R10.2 exit - 2026-11-14\n\nClosed in SCHOOF_COMPLEXITY_WORK.md: 28 exact names/three modules and a fresh\n'
         'standard-axiom query. Retire the 1-2-hour allowance; 12 rounds / 8.25-18\n'
         'provisional focused hours plus builds remain. The card below is historical.\n\n'
         '### R10.2 — classical Schoof complexity\n' + card)
changes[h] = hist
w = root / 'docs/SCHOOF_COMPLEXITY_WORK.md'
work = w.read_text(encoding='utf8').replace(
    'R10.2 development, 2026-11-14. The acceptance receipt is issued only after\n'
    'all source checks and the fresh exact-name standard-axiom query pass.',
    '''R10.2 source-closed, 2026-11-14: **28 exact names in three modules**,
2,722 unchanged prerequisites and a fresh full standard-axiom query.
See the [acceptance receipt](benchmarks/schoof-complexity-source-checkpoint.json).
All source checks have zero diagnostics: two endpoints at 2048 MiB and
26 at 3072 MiB. The full name query passed at 3072 MiB in 40.218 seconds.
The two failed-development checks and one warning-bearing check are retained.''')
changes[w] = work
notice = '''## Current classical-complexity exit and mathematical plan - 2026-11-14

**R0-R9 / A6e.1 and R10.1-R10.2 are source-closed on their stated domains.**
The [new classical package](SCHOOF_COMPLEXITY_WORK.md) passes **28 exact
names in three modules**, a fresh standard-axiom query and 2,722 unchanged
prerequisite pins. The same actual report has its cardinality result and
a complete degree-14 signed-input work bound; the canonical field-width
specialization requires bounded public settings. Primality, actual
admission, sampler shape and native-domain premises remain explicit.
The conservative degree-14 majorant does not certify the paper's
ninth-power bound. Source checks have zero diagnostics; the thin helper
uses 2048 MiB, the full-curve modules/query 3072 MiB by pinned import-baseline
reuse. The query takes 40.218 seconds. Prior sources/native evidence are
reused by exact hash; no native code changed or ran. All six delegated
hashes match. No owned compiler is live. Published combined baseline
remains 8,691; R11 owns the fresh combined source build.

**12 acceptance rounds remain: seven R10 and five R11. Next: R10.3.**
The [detailed plan](PURE_MATH_ROUNDS.md) covers every remaining mathematical
obligation, existing inputs, ordered tasks, exact exits and evidence.
It now includes 43 individual paper-result/boundary worklist rows. Finish
SEA's deterministic controller bound and separate conditional faster claims,
then the four scoped paper audits, complete 66-challenge probability/errata
reconciliation, A6e.2 and final combined publication/handoff.

Retiring only R10.2's 1-2-hour allowance leaves **8.25-18 provisional focused
hours plus builds**. Reforecast at R10.3/R10.5; new required mathematics
needs an exact repair and explicit count/forecast revision. C2 is inactive.
Pure mathematics only; protected host/protocol work stays delegated.
Conditional laws remain theorem premises. A6e.2 and the whole 1-66 goal
remain open. Older dated notices below retain their historical scope.

'''
for name in ['MATHEMATICAL_GAPS', 'REMAINING_GAPS', 'SCHOOF_COUNTER_COST_GAPS',
             'RESEARCH_PAPERS', 'FORMALIZATION_STATUS', 'PROOF_COVERAGE', 'RELIABILITY']:
    q = root / 'docs' / (name + '.md')
    text = q.read_text(encoding='utf8')
    text = text.replace('## Current mathematical checkpoint - 2026-11-14',
                        '## Historical arithmetic-model checkpoint - 2026-11-14', 1)
    text = text.replace('## Complete R10.1 arithmetic model and remaining plan - 2026-11-14',
                        '## Historical complete R10.1 arithmetic model and plan - 2026-11-14', 1)
    head, body = text.split('\n', 1)
    changes[q] = head + '\n\n' + notice + body.lstrip('\n')
q = root / 'docs/SEA_CONTROLLER_WORK.md'
changes[q] = q.read_text(encoding='utf8').replace(
    'Continue **R10.2**\nin the [detailed plan](PURE_MATH_ROUNDS.md): 13 acceptance rounds remain.',
    'The [R10.2 classical package](SCHOOF_COMPLEXITY_WORK.md) also passes 28\n'
    'exact names. Continue **R10.3** in the [detailed plan](PURE_MATH_ROUNDS.md):\n'
    '12 acceptance rounds remain.')
q = root / 'docs/CURVE_AUXILIARY_SHARP_WORK.md'
changes[q] = q.read_text(encoding='utf8').replace(
    'This is a completed component of **R9.2b, which remains open**. The\n'
    '[remaining execution plan](PURE_MATH_ROUNDS.md) still has 18 acceptance rounds.',
    'This is a completed component of R9.2b, now closed in the complete R9\n'
    'receipt. R10.1-R10.2 are also closed. The [current execution plan](PURE_MATH_ROUNDS.md)\n'
    'has 12 acceptance rounds; R10.3 is next. The component evidence below\n'
    'retains its original scope.')
for path, value in changes.items():
    path.write_text(value, encoding='utf8')

state_path = root / 'outputs/research/mathematics/controller-wip.json'
state = json.loads(state_path.read_text(encoding='utf8'))
ids = re.findall(r'^\| (R[0-9][^ |]*) \|', s.split('## Exact remaining execution rounds', 1)[1].split('The paper coverage partition', 1)[0], re.M)
assert len(ids) == 12 and ids[0] == 'R10.3'
state.update(recordedAtUtc=datetime.now(UTC).isoformat(), nextPacket='R10.3',
             nextExecutionRound='R10.3', remainingExecutionRounds=12, executionRoundIds=ids,
             unfinishedPackets=12, plannedProofOrder=ids, liveOwnedProcess=None,
             completeR102=True, completedR10ExecutionRounds=['R10.1', 'R10.2'],
             currentReceipt=receipt_path, currentProofMap='docs/SCHOOF_COMPLEXITY_WORK.md',
             planSha256=sha256((root / 'docs/PURE_MATH_ROUNDS.md').read_bytes()).hexdigest(),
             provisionalFocusedHours=[8.25, 18], currentR102Drafts=[],
             nextConcreteAction='R10.3: join the checked degree-29 SEA radius price to the same actual entry report and cardinality. Export signed IsBigO, then canonical default/supplied limits with explicit settings bounds; default matching gives a quadratic rebase (candidate degree 58). Audit the separately conditional faster literature claims; full source/name gate before R10.4a.',
             forecastScope='Remaining provisional focused work after complete R10.2. Retire only its 1-2-hour allowance. Build waits and newly evidenced required paper repairs excluded. Review at R10.3/R10.5; historical active time remains unknown.',
             planRevision='2026-11-14: R10.2 passes 28 exact names/three modules and a fresh standard-axiom query, 2722 prerequisite pins. 12 acceptance rounds / 8.25-18 provisional focused hours plus builds remain. Added all 43 result/boundary worklist rows. Next R10.3. A6e.2 and whole goal remain open.',
             counterUnits={'remainingRounds': 'milestones (legacy alias)', 'remainingMilestones': 'milestones', 'remainingExecutionRounds': 'acceptance rounds', 'unfinishedPackets': 'acceptance rounds (legacy alias)'},
             currentR102Component={'receipt': receipt_path, 'endpoints': 28, 'modules': 3,
                                  'completeR102': True, 'freshCombinedExactNameQuery': True,
                                  'freshCombinedSourceBuild': False})
if receipt_path not in state['currentR10ComponentReceipts']:
    state['currentR10ComponentReceipts'].append(receipt_path)
state_path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(updatedDocuments=len(changes), remainingRounds=12, next='R10.3')))

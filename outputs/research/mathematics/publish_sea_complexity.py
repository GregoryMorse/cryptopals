"""Publish the accepted R10.3 exit; keep the full mathematical goal open."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
RECEIPT = 'docs/benchmarks/sea-complexity-source-checkpoint.json'
r = json.loads((ROOT / RECEIPT).read_text(encoding='utf8'))
assert r['passed'] and r['completeR103'] and r['theorems'] == 24
changes = {}
plan_path = ROOT / 'docs/PURE_MATH_ROUNDS.md'
s = plan_path.read_text(encoding='utf8')
card = s.split('### R10.3 — controller and faster SEA claims\n', 1)[1].split('### R10.4a —', 1)[0]
closed = '''## Closed R10.3: complete SEA complexity and faster-claim boundaries

The [complete SEA package](SEA_COMPLEXITY_WORK.md) and
[receipt](benchmarks/sea-complexity-source-checkpoint.json) pass **24 exact
names in three modules**, a fresh standard-axiom query and 2,725 unchanged
prerequisite pins. The same actual report has its cardinality result and
complete work asymptotics: degree 29 in the full input radius, degree 58 in
field bits for bounded canonical/default inputs, and degree `29*d` under
the explicit supplied-limit magnitude/raw-width/public-settings bounds.
All original input policies/layouts/routes are covered. No fast-success
hypothesis enters the deterministic bound; admission and the mathematical/
sampler/native domains remain explicit for cardinality.

The seven-row primary-paper comparison separates useful-prime supply,
local kernel costs, generation versus precomputation, arithmetic models,
candidate completion and point/root availability. No unsupported tight
literature exponent becomes an implementation guarantee. Source checks
have zero diagnostics: three endpoints at 2048 MiB and 21 at 3072 MiB by
pinned unchanged import-baseline reuse. The fresh query passes at 3072 MiB
in 24.286 seconds. Prerequisite/native evidence is reused by exact hash;
R11 remains the fresh combined source build. The complete work card is
in the planning history. Next is R10.4a.

'''
s = s.replace('### R10.3 — controller and faster SEA claims\n' + card, closed, 1)
s = s.replace('after the complete R10.2 classical-complexity exit.', 'after the complete R10.3 SEA-complexity exit.')
s = s.replace('**12 execution rounds remain', '**11 execution rounds remain')
s = s.replace('**R0-R9 and R10.1-R10.2 are source-closed. Next: R10.3.**',
              '**R0-R9 and R10.1-R10.3 are source-closed. Next: R10.4a.**')
s = s.replace('30 acceptance exits; 12 are open', '30 acceptance exits; 11 are open')
s = s.replace('8.25-18', '7.25-16').replace('8.25–18', '7.25–16')
s = s.replace('Closing R10.2 retires its 1-2-hour allowance.', 'Closing R10.3 retires its 1-2-hour allowance.')
s = s.replace('Review after R10.3 and R10.5.', 'Review after R10.5; the R10.3 review retains the other card allowances.')
s = s.replace('model gate. R10.2 now exports the complete classical asymptotic/cardinality\n'
              'composition. R10.3 must do the same for the SEA controller and compare\n'
              'implemented arithmetic with the paper claims.',
              'model gate. R10.2-R10.3 now export both complete asymptotic/cardinality\n'
              'compositions and the implementation-versus-paper comparison. The remaining\n'
              'R10 rounds audit every required paper result, probability event and erratum.')
s = re.sub(r'^\| Remaining SEA asymptotic;.*\n', '', s, flags=re.M)
s = re.sub(r'^\| R10\.3 \|.*\n', '', s, flags=re.M)
s = s.replace('**12 acceptance rounds, not 12 short agent turns**', '**11 acceptance rounds, not 11 short agent turns**')
s = s.replace("**Execution priority:** R10.1-R10.2 are checked. Finish R10.3's complete\n"
              'deterministic controller asymptotic/cardinality package and the separate\n'
              'faster-claim table.',
              '**Execution priority:** R10.1-R10.3 are checked. Execute R10.4a in its\n'
              'fifteen-ID worklist order, mapping each required mathematical result to\n'
              'its exact checked endpoint/domain and repairing any required omission.')
s = s.replace('Closed R10.2 retires 1–2 hours; review at R10.3/R10.5 exits',
              'Closed R10.3 retires 1–2 hours; next review at R10.5')
a = s.index('R10.2 now passes 28 exact names')
b = s.index('Keep field bits, raw signed height', a)
final_seconds = round(sum(item['seconds'] for item in r['sourceCompilation'].values()), 3)
s = s[:a] + f'''R10.2 passes its complete 28-name classical package. R10.3 now also passes
24 names in three modules and its fresh full standard-axiom query. Its
final source checks total {final_seconds} compiler seconds and its query
takes 24.286 seconds; failed-development evidence is separate. This is
not measured hands-on work or a fresh combined source rebuild.

The R10.3 forecast review removes its completed 1-2-hour allowance from
8.25-18, leaving **11 rounds / 7.25-16 provisional focused hours plus build
waits**: six R10 and five R11. With both complexity packages checked, the
remaining uncertainty is required-result mapping/repairs across 43 papers
and the final inventory/build. Retain the other per-card allowances; review
again at R10.5. A newly evidenced required omission needs its exact statement,
bounded repair and explicit count/forecast revision. Historical active
development time is unknown.

''' + s[b:]
s = s.replace('R10.2 is also closed below; next is R10.3.', 'R10.2-R10.3 are also closed below; next is R10.4a.')
s = s.replace('The full work card is retained in the planning history. Next is R10.3.',
              'The full work card is retained in the planning history. R10.3 also closes below.')
s = s.replace('**12 remain in two\nmilestones**', '**11 remain in two\nmilestones**')
s = s.replace('the complete R9 milestone and R10.1-R10.2. C1', 'the complete R9 milestone and R10.1-R10.3. C1')
s = s.replace('making 13 remaining', 'making 12 remaining')
changes[plan_path] = s
h = ROOT / 'docs/PURE_MATH_ROUNDS_HISTORY.md'
hist = h.read_text(encoding='utf8').replace('Archived through R10.2', 'Archived through R10.3', 1)
hist = hist.replace('current 12-round plan', 'current 11-round plan', 1)
hist += ('\n\n## R10.3 exit - 2026-11-14\n\nClosed in SEA_COMPLEXITY_WORK.md: 24 exact names/three modules, 2725\n'
         'prerequisite pins and a fresh standard-axiom query. Retire its 1-2-hour\n'
         'allowance: 11 rounds / 7.25-16 provisional focused hours plus builds\n'
         'remain. The following card and its forecast are historical.\n\n'
         '### R10.3 — controller and faster SEA claims\n' + card)
changes[h] = hist.rstrip() + '\n'
w = ROOT / 'docs/SEA_COMPLEXITY_WORK.md'
changes[w] = w.read_text(encoding='utf8').replace(
    'R10.3 development, 2026-11-14. Acceptance requires all source checks and a\n'
    'fresh exact-name standard-axiom query; a draft or successful fixture is not\n'
    'this gate.',
    '''R10.3 source-closed, 2026-11-14: **24 exact names in three modules**,
2,725 unchanged prerequisites and a fresh full standard-axiom query.
See the [acceptance receipt](benchmarks/sea-complexity-source-checkpoint.json).
All source checks have zero diagnostics: three endpoints at 2048 MiB,
21 at 3072 MiB. The fresh query passes at 3072 MiB in 24.286 seconds.
The failed parser-development check is retained separately.''')
notice = '''## Current SEA-complexity exit and mathematics plan - 2026-11-14

**R0-R9 / A6e.1 and R10.1-R10.3 are source-closed on their stated domains.**
The [SEA package](SEA_COMPLEXITY_WORK.md) passes **24 exact names in three
modules**, a fresh standard-axiom query and 2,725 unchanged prerequisites.
The actual report's complete work has degree 29 in the full original radius,
degree 58 for bounded canonical/default inputs, and degree `29*d` under
explicit supplied-limit growth bounds. Its cardinality premise retains
prime-field, actual admission, sampler-shape and native domains. All policies,
layouts and kernel routes are covered; no successful fast path is assumed.
The separate seven-row primary-paper table labels every tighter claim's
arithmetic/precomputation/availability boundary. Source diagnostics are zero:
three endpoints at 2048 MiB, 21 at 3072 MiB by pinned import-baseline reuse.
The fresh query takes 24.286 seconds at 3072 MiB.

**11 acceptance rounds remain: six R10 and five R11. Next: R10.4a.**
The [plan](PURE_MATH_ROUNDS.md) gives every round exact inputs, ordered tasks,
acceptance checks and evidence, including 43 paper-result worklist rows and
the required 66-challenge crosswalk. Both complexity packages now pass.
The R10.3 forecast review retires only its 1-2-hour allowance, leaving
**7.25-16 provisional focused hours plus builds**; review again at R10.5.
Required new mathematics needs an exact repair and explicit count/forecast
revision. C2 stays inactive. Published combined baseline remains 8,691;
R11 owns the fresh combined source build and reproducible checkout check.
Source/native evidence is reused by exact hash. No native code changed or
ran; all six delegated hashes match and no owned compiler is live. Pure
mathematics only: host/protocol/distribution interpretation stays delegated.
A6e.2 and the full goal remain open. Older dated notices below are historical.

'''
for name in ['MATHEMATICAL_GAPS', 'REMAINING_GAPS', 'SCHOOF_COUNTER_COST_GAPS',
             'RESEARCH_PAPERS', 'FORMALIZATION_STATUS', 'PROOF_COVERAGE', 'RELIABILITY']:
    q = ROOT / 'docs' / (name + '.md')
    text = q.read_text(encoding='utf8').replace('## Current classical-complexity exit and mathematical plan - 2026-11-14',
                                             '## Historical classical-complexity exit and plan - 2026-11-14', 1)
    head, body = text.split('\n', 1)
    changes[q] = head + '\n\n' + notice + body.lstrip('\n')
q = ROOT / 'docs/SEA_CONTROLLER_WORK.md'
changes[q] = q.read_text(encoding='utf8').replace(
    'exact names. Continue **R10.3** in the [detailed plan](PURE_MATH_ROUNDS.md):\n'
    '12 acceptance rounds remain.',
    'exact names. The [R10.3 SEA package](SEA_COMPLEXITY_WORK.md) now also\n'
    'passes 24 exact names with actual cardinality/asymptotic exports. Continue\n'
    '**R10.4a** in the [detailed plan](PURE_MATH_ROUNDS.md): 11 rounds remain.')
q = ROOT / 'docs/CURVE_AUXILIARY_SHARP_WORK.md'
changes[q] = q.read_text(encoding='utf8').replace(
    'receipt. R10.1-R10.2 are also closed. The [current execution plan](PURE_MATH_ROUNDS.md)\n'
    'has 12 acceptance rounds; R10.3 is next.',
    'receipt. R10.1-R10.3 are also closed. The [current execution plan](PURE_MATH_ROUNDS.md)\n'
    'has 11 acceptance rounds; R10.4a is next.')
for path, value in changes.items():
    path.write_text(value, encoding='utf8')

state_path = ROOT / 'outputs/research/mathematics/controller-wip.json'
state = json.loads(state_path.read_text(encoding='utf8'))
ids = re.findall(r'^\| (R[0-9][^ |]*) \|', s.split('## Exact remaining execution rounds', 1)[1].split('The paper coverage partition', 1)[0], re.M)
assert len(ids) == 11 and ids[0] == 'R10.4a'
state.update(recordedAtUtc=datetime.now(UTC).isoformat(), nextPacket='R10.4a',
             nextExecutionRound='R10.4a', remainingExecutionRounds=11, executionRoundIds=ids,
             unfinishedPackets=11, plannedProofOrder=ids, liveOwnedProcess=None,
             completeR103=True, completedR10ExecutionRounds=['R10.1', 'R10.2', 'R10.3'],
             currentReceipt=RECEIPT, currentProofMap='docs/SEA_COMPLEXITY_WORK.md',
             planSha256=sha256(plan_path.read_bytes()).hexdigest(), provisionalFocusedHours=[7.25, 16],
             currentR103Drafts=[], pendingR103Audit=None, freshComponentAxiomEndpoints=24,
             nextConcreteAction='R10.4a: follow P1-P15 worklist order; inspect each exact required paper subset and map manual routes, checked endpoints/receipt, domain, assumptions, probability events and errata. Reuse closed mathematics, repair required pure-math omissions, leave host/protocol interpretations delegated. Save the complete 15-ID result manifest before R10.4b.',
             forecastScope='After complete R10.3 review: both complexity packages checked. Retire only its 1-2-hour allowance; retain paper/publication allowances, review at R10.5. Build waits and newly evidenced required paper repairs excluded; historical active time unknown.',
             planRevision='2026-11-14: R10.3 passes 24 exact names/three modules, fresh standard-axiom query and 2725 prerequisites. Full-radius degree 29/default degree 58/supplied degree 29*d; seven-row faster-claim table. Next R10.4a; 11 rounds / 7.25-16 provisional focused hours plus builds. A6e.2 and whole goal open.',
             currentR103Component={'receipt': RECEIPT, 'endpoints': 24, 'modules': 3,
                                  'completeR103': True, 'freshCombinedExactNameQuery': True,
                                  'freshCombinedSourceBuild': False},
             r103ForecastReview={'finalSourceCompilerSeconds': final_seconds, 'querySeconds': 24.286,
                                 'historicalActiveTimeMeasured': False, 'otherAllowancesRetained': True,
                                 'remainingFocusedHours': [7.25, 16], 'nextReview': 'R10.5'})
if RECEIPT not in state['currentR10ComponentReceipts']:
    state['currentR10ComponentReceipts'].append(RECEIPT)
state_path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(updatedDocuments=len(changes), remainingRounds=11, next='R10.4a')))

"""Publish checked P1 progress and the explicit P15 round/count revision, once."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
RECEIPT = 'docs/benchmarks/foundational-paper-source-checkpoint.json'
receipt = json.loads((ROOT / RECEIPT).read_text(encoding='utf8'))
assert receipt['passed'] and receipt['projectSources'] == 113 and receipt['theorems'] == 11
assert not receipt['completeR104a'] and not receipt['completeGoal']

notice = '''## Current foundational-paper checkpoint and remaining plan - 2026-11-14

The [fresh foundational checkpoint](FOUNDATIONAL_PAPER_WORK.md) passes 113
project sources across 36 roots at 2048 MiB with zero source diagnostics.
Eleven new exact padding-oracle endpoints pass a fresh standard-axiom query:
complete collected-match uniqueness, complete CBC recovery and a conservative
4352 queries per AES block. External library artifacts are reused; this is
a component build, not the final combined publication or all-paper audit.

**13 acceptance rounds remain: eight R10 and five R11. Next: R10.4a1.**
The [complete plan](PURE_MATH_ROUNDS.md) now gives two evidenced P15 omissions
their own ordered cards: actual manual LZSS/cache/overlapping decode, then
exact first-eight beam selection and a checked recovery certificate domain.
Existing token-length lemmas do not establish these claims. Required pure
mathematics remains here; host/oracle interpretation stays delegated.
The other eleven card allowances are retained, adding 3.5-7 provisional
focused hours: **10.75-23 hours plus build waits** remain. Review after
R10.4a2 and R10.5; this is not measured historical time or a deadline.

R0-R9 / A6e.1 and R10.1-R10.3 remain source-closed on their stated domains.
Published combined baseline remains 8,691. R10.4a, A6e.2, R11 publication
and the full goal remain open. No protected native source changed or ran;
all six delegated hashes match and no owned compiler remains live. C2
is inactive. Older dated notices below are historical.

'''
for name in ['MATHEMATICAL_GAPS', 'REMAINING_GAPS', 'SCHOOF_COUNTER_COST_GAPS',
             'RESEARCH_PAPERS', 'FORMALIZATION_STATUS', 'PROOF_COVERAGE', 'RELIABILITY']:
    path = ROOT / 'docs' / (name + '.md')
    text = path.read_text(encoding='utf8')
    assert '## Current foundational-paper checkpoint' not in text, 'One-shot publication already applied'
    text = text.replace('## Current SEA-complexity exit and mathematics plan - 2026-11-14',
                        '## Historical SEA-complexity exit and plan - 2026-11-14', 1)
    head, body = text.split('\n', 1)
    path.write_text(head + '\n\n' + notice + body.lstrip('\n'), encoding='utf8')

dispatch = '''# Remaining pure mathematics

**Current round: R10.4a1. 13 acceptance rounds remain.** Follow the
[complete ordered cards](PURE_MATH_ROUNDS.md) without routine confirmation.
R10.4a's P1-P15 audit is active but cannot close before its two new P15
mathematical repairs. Preserve the inspected P1-P14 work and fresh build;
do not restart closed curve theory or the whole foundational build.

## Checked current work

The [foundational component](FOUNDATIONAL_PAPER_WORK.md) freshly compiles
113 project sources/36 roots at 2048 MiB with zero source diagnostics:
1278.302 compiler seconds. Eleven new exact P1 names pass their standard-
axiom query at 2048 MiB in 1.062 seconds. Complete collected-match uniqueness
and a conservative 4352-query-per-AES-block bound compose with existing
complete CBC recovery. No native code changed or ran; all protected hashes
match. No owned compiler is live. Source and query evidence are retained
in the component receipt; external library artifacts are reused.

R0-R9 / A6e.1 and R10.1-R10.3 remain source-closed. Published combined
baseline remains 8,691. This component does not close R10.4a or A6e.2.

## Next actions

1. R10.4a1: formalize the actual greedy manual LZSS program, ordered triple
   cache and maximal/oldest-tie match scan. Prove progress, valid fields,
   lossless overlapping decode and generated encoded length. Start with
   the two manual codec files and `lean/LZSSLength.lean`; no zlib proof.
2. R10.4a2: prove equivalence of the manual collector and reference
   minimum/filter/take, exact first-eight membership and the full beam
   invariant. Prove tie-overflow and final-ambiguity cases, then recovery
   on a checked score/rank certificate domain. Do not assume the required
   surviving prefix or relabel missing algorithmic mathematics as host work.
3. Return to R10.4a: retain the P1-P14 inspection, map every required P1-P15
   subset to exact manual routes/endpoints/domains and produce the full
   checked manifest. The partial source receipt cannot replace that gate.
4. Continue R10.4b/c/d in order, all-paper and exactly-66-challenge
   reliability/errata reconciliation, A6e.2, then R11 registration,
   preflight, fresh combined build, release and exact delegated handoff.

| Milestone | Remaining rounds | Required exit |
| --- | ---: | --- |
| R10 | 8 | Two P15 repairs, four paper audits, reconciliation and A6e.2 |
| R11 | 5 | Registration, preflight, fresh build, release and handoff |

Each round has inputs, ordered steps, acceptance checks, evidence and its
next ID. Forty-three paper-result worklist rows and the separate exact
66-challenge crosswalk cover the entire remaining mathematical ledger.
The revised allowance is **10.75-23 provisional focused hours plus builds**;
review after R10.4a2 and R10.5. Historical active time was not measured.
Further required omissions need exact evidence, a bounded card and an
explicit count/forecast revision. C2 remains inactive.

```text
python -X utf8 outputs/research/mathematics/checkpoint_foundational_papers.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```

Pure mathematics only. No protected imports/execution, global challenge
runner, exhaustive RC4 or new remote export. One owned compiler at a time;
thin closures initially 2048 MiB, larger caps only with recorded failure
or pinned unchanged import-baseline evidence. Never edit queued sources.
Keep conditional population laws explicit and the full goal active.
'''
(ROOT / 'docs/PURE_MATH_NEXT.md').write_text(dispatch, encoding='utf8')

history = ROOT / 'docs/PURE_MATH_ROUNDS_HISTORY.md'
text = history.read_text(encoding='utf8')
text = text.replace('current 11-round plan', 'current 13-round plan', 1)
text += '''

## P15 scope correction and foundational checkpoint - 2026-11-14

The 113-project-source/36-root isolated foundational build passes at
2048 MiB, with zero source diagnostics; eleven new P1 names pass a fresh
standard-axiom query. This is partial R10.4a progress, not its gate.
Source compiler time is 1278.302 seconds; the query takes 1.062 seconds.

Inspection finds two required mathematical omissions in P15: the actual
greedy LZSS/cache/overlap program, and exact bounded beam/tie-cap survival.
Add R10.4a1 and R10.4a2 before the still-open R10.4a result audit. The
eleven base exits and their allowances remain; these two cards add
3.5-7 hours. Total: 13 exits / 10.75-23 provisional focused hours plus
build waits. Review after R10.4a2 and R10.5. Historical active time unknown.
See FOUNDATIONAL_PAPER_WORK.md and the current detailed cards for exact
contracts. No new scope closure or unconditional identifiability is claimed.
'''
history.write_text(text, encoding='utf8')

for name in ['SEA_CONTROLLER_WORK', 'CURVE_AUXILIARY_SHARP_WORK']:
    path = ROOT / 'docs' / (name + '.md')
    text = path.read_text(encoding='utf8')
    text = text.replace('**R10.4a** in the [detailed plan](PURE_MATH_ROUNDS.md): 11 rounds remain.',
                        '**R10.4a1** in the [detailed plan](PURE_MATH_ROUNDS.md): 13 rounds remain.')
    text = text.replace('has 11 acceptance rounds; R10.4a is next.',
                        'has 13 acceptance rounds; R10.4a1 is next.')
    path.write_text(text, encoding='utf8')

plan = ROOT / 'docs/PURE_MATH_ROUNDS.md'
text = plan.read_text(encoding='utf8')
ids = re.findall(r'^\| (R[0-9][^ |]*) \|', text.split('## Exact remaining execution rounds', 1)[1].split('The paper coverage partition', 1)[0], re.M)
assert len(ids) == 13 and ids[:3] == ['R10.4a1', 'R10.4a2', 'R10.4a']
path = ROOT / 'outputs/research/mathematics/controller-wip.json'
state = json.loads(path.read_text(encoding='utf8'))
state.update(recordedAtUtc=datetime.now(UTC).isoformat(), nextPacket=ids[0],
             nextExecutionRound=ids[0], remainingExecutionRounds=len(ids),
             unfinishedPackets=len(ids), executionRoundIds=ids, plannedProofOrder=ids,
             liveOwnedProcess=None, currentReceipt=RECEIPT,
             currentProofMap='docs/FOUNDATIONAL_PAPER_WORK.md',
             planSha256=sha256(plan.read_bytes()).hexdigest(), provisionalFocusedHours=[10.75, 23],
             currentR104aDrafts=[], completeR104a=False,
             checkedModules=list(receipt['sourceCompilation']), freshComponentAxiomEndpoints=11,
             nextConcreteAction='R10.4a1: prove the actual greedy manual LZSS/cache/overlapping-decoder program, then R10.4a2 exact first-eight beam/certificate domain; return to the still-open P1-P15 manifest.',
             forecastScope='Eleven existing allowances retained; two evidenced P15 repairs add 3.5-7 provisional focused hours. Review after R10.4a2 and R10.5. Build waits separate; no measured historical active time.',
             planRevision='2026-11-14: foundational113-source/11-new-name checkpoint passes. Two exact P15 omissions add R10.4a1/a2 before R10.4a; 13 rounds / 10.75-23 provisional hours plus builds. No paper gate closes.',
             currentR104aProgress={
                 'P1': 'Eleven new complete-scan cost/collection endpoints checked at 2048 MiB; fresh exact-name standard-axiom audit passes.',
                 'P1-P14': 'Inspected source mathematics; full result manifest not yet accepted.',
                 'P15': 'Actual greedy LZSS/cache/overlap and exact first-eight beam/certificate mathematics missing; two named repair rounds.',
                 'foundationalSourceCheckpoint': RECEIPT,
                 'roundClosed': False, 'newAcceptanceRounds': 2,
                 'forecastRevision': 'Add 3.5-7 hours; retain the eleven existing allowances.'},
             requiredP15RepairRounds=['R10.4a1', 'R10.4a2'])
if RECEIPT not in state['currentR10ComponentReceipts']:
    state['currentR10ComponentReceipts'].append(RECEIPT)
path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(updated=True, next=ids[0], remainingRounds=len(ids), componentOnly=True)))

"""Publish the checked R10.4a1 exit and advance exactly one acceptance round."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
RECEIPT = 'docs/benchmarks/lzss-program-source-checkpoint.json'
r = json.loads((ROOT / RECEIPT).read_text(encoding='utf8'))
assert r['passed'] and r['completeR104a1'] and r['theorems'] == 70 and not r['completeGoal']
path = ROOT / 'docs/PURE_MATH_ROUNDS.md'
s = path.read_text(encoding='utf8')
marker = '### R10.4a1 — actual manual LZSS program\n'
assert marker in s, 'One-shot publication already applied'
card = s.split(marker, 1)[1].split('### R10.4a2 —', 1)[0]
closed = '''## Closed R10.4a1: actual manual LZSS program

The [manual-codec package](LZSS_PROGRAM_WORK.md) passes 70 exact names in
seven modules, zero-diagnostic sources and a fresh standard-axiom query,
all at 2048 MiB. Eleven unchanged project prerequisites reuse the fresh
foundational build. Complete ordered cache contents, bounded maximal
matches, oldest ties, valid emission, full consumption, overlapping decode,
both key encodings, actual byte round trip, malformed-pair rejection and
generated OTP/CBC length laws are proved for all finite byte lists.

This is algorithm-level source correspondence on explicit mathematical
and native representation domains, not native AST/runtime verification.
The codec's wrong-or-no-result event is empty on its mathematical domain;
the challenge-51 secret-selection guarantee remains R10.4a2. Final sources
total 9.073 compiler seconds and the full query takes 1.075 seconds. These
are not measured hands-on time. Retire this card's 2-4-hour allowance;
12 rounds / 8.75-19 provisional focused hours plus builds remain. Published
combined baseline remains 8,691; R11 remains the fresh combined audit.
The complete closed card is in the planning history. Next: R10.4a2.

'''
s = s.replace(marker + card, closed, 1)
s = s.replace('after the foundational-paper source checks and the P15 omission review.',
              'after the complete R10.4a1 manual-codec exit.')
s = s.replace('**13 execution rounds remain', '**12 execution rounds remain')
s = s.replace('Next: R10.4a1.**', 'Next: R10.4a2.**', 1)
s = s.replace("paper audit remains open; its two newly identified P15 mathematical repairs\n"
              'are explicit prerequisite rounds, not a reset of the inspected P1-P14 work.',
              'paper audit remains open; its actual-codec repair is now checked and the\n'
              'bounded-beam repair remains. Preserve the inspected P1-P14 work.')
s = s.replace('11 base exits and two\nnew P15 repair exits are open.',
              '11 base exits and one\nP15 beam-repair exit are open.')
s = s.replace('**10.75-23 focused hours plus build\nwaits**. The P15 review adds 3.5-7 hours for the two evidenced repairs;\n'
              'the eleven existing card allowances are retained.',
              "**8.75-19 focused hours plus build\nwaits**. R10.4a1 retires its 2-4-hour allowance; the beam repair and the\n"
              'eleven existing card allowances are retained.')
s = re.sub(r'^\| R10\.4a1 \|.*\n', '', s, flags=re.M)
s = s.replace('**13 acceptance rounds, not 13 short agent turns**',
              '**12 acceptance rounds, not 12 short agent turns**')
s = s.replace('R10.1-R10.3 are checked. Retain the completed\n'
              'foundational source checks and the inspected P1-P14 evidence. Complete\n'
              'R10.4a1 then R10.4a2, return to the R10.4a fifteen-ID worklist, and map',
              'R10.1-R10.3 and R10.4a1 are checked. Retain the\n'
              'foundational source checks and inspected P1-P14 evidence. Complete\n'
              'R10.4a2, return to the R10.4a fifteen-ID worklist, and map')
s = s.replace('| **Total** | **10.75–23 plus build waits** | Two evidenced P15 repairs add 3.5–7 hours; next review at R10.4a2 |',
              '| **Total** | **8.75–19 plus build waits** | Closed codec repair retires 2–4 hours; next review at R10.4a2 |')
s = s.replace('Add exactly R10.4a1 and R10.4a2, making **13 rounds /\n'
              '10.75-23 provisional focused hours plus build waits**: eight R10 and five\n'
              'R11. This is a scope correction supported by exact missing statements,',
              'The two added cards corrected that scope. R10.4a1 now passes its full\n'
              '70-name source gate, retiring 2-4 hours and leaving **12 rounds /\n'
              '8.75-19 provisional focused hours plus build waits**: seven R10 and five\n'
              'R11. This scope correction and exit have exact checked statements,')
s = s.replace('The current gate is the two P15 repairs and every required',
              'The current gate is the remaining P15 beam repair and every required')
s = s.replace('**13 remain in two', '**12 remain in two')
s = s.replace('including two added P15 repairs.', 'including the remaining one of two added P15 repairs.')
s = s.replace('making 14 remaining', 'making 13 remaining')
path.write_text(s, encoding='utf8')

history = ROOT / 'docs/PURE_MATH_ROUNDS_HISTORY.md'
text = history.read_text(encoding='utf8').replace('current 13-round plan', 'current 12-round plan', 1)
text += ('\n\n## R10.4a1 exit - 2026-11-14\n\n'
         'Actual handwritten LZSS program: 70 exact names/seven modules, eleven\n'
         'unchanged prerequisites, fresh standard-axiom query, all at 2048 MiB.\n'
         'Retire 2-4 hours: 12 rounds / 8.75-19 provisional focused hours plus\n'
         'build waits remain. The following card and allowance are historical.\n\n'
         + marker + card)
history.write_text(text.rstrip() + '\n', encoding='utf8')

notice = '''## Current manual-codec exit and mathematics plan - 2026-11-14

**R10.4a1 is source-closed** in the [manual LZSS package](LZSS_PROGRAM_WORK.md):
70 exact names/seven modules, zero source diagnostics and a fresh full
standard-axiom query, all at 2048 MiB. The actual cache, maximal/oldest-tie
selection, full consumption, overlapping decode, byte serialization and
all-finite-input round trip are proved. Both key encodings, invalid-pair
rejection and generated OTP/CBC length laws are included. Eleven unchanged
prerequisites reuse the fresh foundational source checks. No native code
changed or ran; protected hashes match and no owned compiler is live.

**12 acceptance rounds remain: seven R10 and five R11. Next: R10.4a2.**
The [detailed plan](PURE_MATH_ROUNDS.md) retires the checked codec card's
2-4-hour allowance: **8.75-19 provisional focused hours plus builds** remain.
The exact first-eight beam/certificate proof is still open; a lossless codec
does not prove the secret survives tie truncation. R10.4a, A6e.2 and the full
goal remain open. R0-R9 / A6e.1 and R10.1-R10.3 stay closed on their stated
domains. Published combined baseline remains 8,691; R11 owns the fresh
combined publication. Pure mathematics only. Earlier dated notices below
are historical; no unproved population law is converted into a theorem.

'''
for name in ['MATHEMATICAL_GAPS', 'REMAINING_GAPS', 'SCHOOF_COUNTER_COST_GAPS',
             'RESEARCH_PAPERS', 'FORMALIZATION_STATUS', 'PROOF_COVERAGE', 'RELIABILITY']:
    path = ROOT / 'docs' / (name + '.md')
    text = path.read_text(encoding='utf8').replace(
        '## Current foundational-paper checkpoint and remaining plan - 2026-11-14',
        '## Historical foundational-paper checkpoint and plan - 2026-11-14', 1)
    head, body = text.split('\n', 1)
    path.write_text(head + '\n\n' + notice + body.lstrip('\n'), encoding='utf8')

dispatch = '''# Remaining pure mathematics

**Current round: R10.4a2. 12 acceptance rounds remain.** Follow the
[ordered cards](PURE_MATH_ROUNDS.md) without routine confirmation.
R10.4a1 now closes; the P1-P15 scope audit remains open until its beam
repair and complete result manifest pass. Preserve the P1-P14 inspection
and fresh foundational build instead of restarting unrelated proofs.

## Latest checked exit

The [manual LZSS package](LZSS_PROGRAM_WORK.md) has 70 exact names in seven
modules and eleven unchanged project prerequisites. All sources pass at
2048 MiB with zero diagnostics; their compiler time totals 9.073 seconds.
The fresh full standard-axiom query passes at 2048 MiB in 1.075 seconds.
Theorems cover the actual ordered cache, maximal/oldest-tie scan, complete
consumption, valid emission, overlapping decode, both native key encodings,
exact byte-pair rejection and all-finite-input byte round trip. Generated
compressed length and OTP/CBC length laws are composed. No native code
changed or ran; protected hashes match and no owned compiler is live.

R0-R9 / A6e.1 and R10.1-R10.3 remain closed on their stated domains.
Published combined baseline stays 8,691; R11 owns the fresh combined audit.

## Next actions: R10.4a2

1. Read the exact selectors in `Python/Set7/Solution7_51.py` and
   `CSharp/Set7/Solution7_51.cs`. Formalize the complete lexicographic score,
   65-alignment sweep, ordered alphabet expansion and first-eight minima.
2. Prove equivalence of the manual one-pass collector and reference
   minimum/filter/take; prove exact membership by earlier-minimum rank,
   bounds and a ninth-tied-candidate counterexample.
3. Prove the full beam/prefix invariant and empty/non-singleton rejection
   cases. Define a finite checkable exact-score/rank certificate and prove
   acceptance implies recovery. Justify any advertised mathematical input
   domain; a hypothesized surviving prefix or successful host run is not
   the required proof. Reuse the checked actual manual codec.
4. Compose the actual length channel and certificate result, pass the
   full source/name/axiom gate, commit, and return to the complete P1-P15
   result manifest. Continue the remaining paper rounds and release in order.

| Milestone | Remaining rounds | Required exit |
| --- | ---: | --- |
| R10 | 7 | Beam repair, four paper audits, reconciliation and A6e.2 |
| R11 | 5 | Registration, preflight, fresh build, release and handoff |

The remaining allowance is **8.75-19 provisional focused hours plus builds**.
R10.4a1 retires its 2-4 hours. Review at R10.4a2 and R10.5. Compiler time
is separate from unmeasured historical active development time. Additional
required omissions need evidence, a bounded card and count/forecast revision.

```text
python -X utf8 outputs/research/mathematics/checkpoint_lzss_program.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```

Pure mathematics only. No protected imports/execution, global challenge
runner, exhaustive RC4 or new remote export. One owned compiler at a time;
thin closures initially 2048 MiB. Never edit a compiling/queued source.
Population laws remain explicit hypotheses. C2 is inactive. R10.4a,
A6e.2, publication and the full 1-66 goal remain open.
'''
(ROOT / 'docs/PURE_MATH_NEXT.md').write_text(dispatch, encoding='utf8')
for name in ['SEA_CONTROLLER_WORK', 'CURVE_AUXILIARY_SHARP_WORK']:
    path = ROOT / 'docs' / (name + '.md')
    text = path.read_text(encoding='utf8').replace('**R10.4a1** in the [detailed plan](PURE_MATH_ROUNDS.md): 13 rounds remain.',
                                                '**R10.4a2** in the [detailed plan](PURE_MATH_ROUNDS.md): 12 rounds remain.')
    text = text.replace('has 13 acceptance rounds; R10.4a1 is next.',
                        'has 12 acceptance rounds; R10.4a2 is next.')
    path.write_text(text, encoding='utf8')

state_path = ROOT / 'outputs/research/mathematics/controller-wip.json'
state = json.loads(state_path.read_text(encoding='utf8'))
assert state['liveOwnedProcess'] is None
plan = ROOT / 'docs/PURE_MATH_ROUNDS.md'
ids = re.findall(r'^\| (R[0-9][^ |]*) \|', s.split('## Exact remaining execution rounds', 1)[1].split('The paper coverage partition', 1)[0], re.M)
assert len(ids) == 12 and ids[:2] == ['R10.4a2', 'R10.4a']
state.update(recordedAtUtc=datetime.now(UTC).isoformat(), nextPacket=ids[0], nextExecutionRound=ids[0],
             unfinishedPackets=len(ids), remainingExecutionRounds=len(ids), executionRoundIds=ids,
             plannedProofOrder=ids, currentReceipt=RECEIPT, currentProofMap='docs/LZSS_PROGRAM_WORK.md',
             planSha256=sha256(plan.read_bytes()).hexdigest(), provisionalFocusedHours=[8.75, 19],
             completeR104a1=True, currentR104a1Drafts=[], freshComponentAxiomEndpoints=70,
             checkedModules=r['modules'],
             nextConcreteAction='R10.4a2: exact first-eight minimum-score beam, collector/filter equivalence, tie-overflow/final-ambiguity cases and finite score/rank certificate recovery domain. Reuse the checked actual LZSS program.',
             forecastScope='R10.4a1 complete: retire 2-4-hour allowance. Remaining twelve cards total 8.75-19 provisional focused hours plus build waits. Review at R10.4a2 and R10.5; historical active time unknown.',
             planRevision='2026-11-14: R10.4a1 passes 70 exact names/seven modules at 2048 MiB. Complete all-input manual codec roundtrip, caches, maximal oldest ties, malformed decoder and length-channel composition. Next R10.4a2; 12 rounds / 8.75-19 hours plus builds. Parent scope remains open.',
             currentR104a1Component={'receipt': RECEIPT, 'endpoints': 70, 'modules': 7,
                                     'completeR104a1': True, 'sourceMemoryCapMiB': 2048,
                                     'sourceCompilerSeconds': r['sourceCompilerSeconds'],
                                     'querySeconds': r['exactNameAxiomQuery']['seconds']})
state['currentR104aProgress']['P15'] = 'Actual manual LZSS/cache/overlap round R10.4a1 closed; first-eight beam and checked score/rank certificate domain remain R10.4a2.'
state['currentR104aProgress']['roundClosed'] = False
state['currentR104aProgress']['remainingRepairRounds'] = ['R10.4a2']
for field, value in [('currentR10ComponentReceipts', RECEIPT), ('completedR10ExecutionRounds', 'R10.4a1')]:
    if value not in state[field]:
        state[field].append(value)
state_path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(updated=True, completeR104a1=True, remainingRounds=len(ids), next=ids[0])))

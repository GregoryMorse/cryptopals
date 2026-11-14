"""Publish checked R10.4a2 progress without closing or renumbering its gate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RECEIPT = 'docs/benchmarks/compression-beam-component-source-checkpoint.json'
r = json.loads((ROOT / RECEIPT).read_text(encoding='utf8'))
assert r['passed'] and r['theorems'] == 80 and not r['completeR104a2'] and not r['completeGoal']

dispatch = '''# Remaining pure mathematics

**Current round: R10.4a2. 12 acceptance rounds remain.** Follow the
[ordered cards](PURE_MATH_ROUNDS.md). The full R10.4a2 gate remains open;
do not mistake its checked component for completed concrete admission.

## Latest checked component

The [compression-beam component](COMPRESSION_BEAM_WORK.md) passes **80 exact
names in 18 modules**, a fresh full standard-axiom query and 17 unchanged
project prerequisites. All sources/query use 2048 MiB; source diagnostics
are zero. Final source checks total 225.53 compiler seconds and the query
takes 12.402 seconds. Development failures are retained separately.

Proved: complete 67-field scoring, ordered minima/collector equivalence,
exact earlier-minimum rank, ninth-tie loss, all intermediate prefixes,
finite beam/rejection/query behavior, executable certificate soundness,
and its instantiation with the actual manual LZSS and stream/CBC lengths.
Eleven kernel chunks check every measured profile's shape and both
channels' strict numerical separation: 44 rows, 2,860 profiles, 185,900
raw lengths. The static teaching computation passes all 44 unique minima
in both channels. It loads no challenge/protocol runner or encryption.

The kernel table checks **do not prove the cached values' origin in the
computed actual compressor**. That exact admission/transport remains
open. No unproved population law or assumed surviving prefix was inserted.
The C# reference List.Sort may reorder ties; the mathematical counterexample,
unique-minimum safe case and required stable-selection native handoff are
recorded. No native source changed; all six delegated hashes match.
No owned compiler or data computation is live.

## Next: complete R10.4a2 admission

1. Reuse every current proof and the 44-row data; do not re-run the whole
   foundational source build. Instantiate exact target/alphabet/row layout
   and assemble the full trace certificate from the retained positions.
2. Prove the layout and certificate/score-table transport, then close its
   admission against the computed manual request/compressor profile.
   The accepted algorithmic proof route avoids enormous literal replays;
   it still needs a proved program/representation bridge and an honest
   distinction between finite computation evidence and kernel facts.
3. Pass only the changed source checks and final full query; create the
   planned full `compression-beam-source-checkpoint.json` only after this
   complete exit passes. Until then retain `completeR104a2=false`.
4. Then return to the complete P1-P15 result manifest, preserving the
   inspected P1-P14 work, and continue the remaining paper rounds/release.

| Milestone | Remaining rounds | Required exit |
| --- | ---: | --- |
| R10 | 7 | Complete beam admission, four paper audits, reconciliation and A6e.2 |
| R11 | 5 | Registration, preflight, fresh build, release and handoff |

The provisional remaining allowance stays **8.75-19 focused hours plus
builds**. No card closes or allowance retires here; review at the full
R10.4a2 exit. Historical active work was not measured. R0-R9 / A6e.1,
R10.1-R10.3 and R10.4a1 remain closed on their stated domains. Published
combined baseline remains 8,691; R11 owns the fresh combined publication.

```text
python -X utf8 outputs/research/mathematics/checkpoint_compression_beam.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
python -X utf8 outputs/research/mathematics/validate_round_plan.py
```

Pure mathematics only; no protected imports/execution, global challenge
runner, exhaustive RC4 or new export. One owned compiler at a time, thin
closures initially 2048 MiB. Never edit queued/compiling sources. R10.4a2,
R10.4a, A6e.2, publication and the complete 1-66 goal remain open.
'''
(ROOT / 'docs/PURE_MATH_NEXT.md').write_text(dispatch, encoding='utf8')
path = ROOT / 'outputs/research/mathematics/controller-wip.json'
state = json.loads(path.read_text(encoding='utf8'))
assert state['liveOwnedProcess'] is None and state['remainingExecutionRounds'] == 12
state.update(recordedAtUtc=datetime.now(UTC).isoformat(),
             previousGoalTurnClassification='progress', currentGoalTurnClassification='progress',
             currentReceipt=RECEIPT, currentProofMap='docs/COMPRESSION_BEAM_WORK.md',
             sourceCheckpointCommit=r['sourceCheckpointCommit'], checkedModules=r['modules'],
             freshComponentAxiomEndpoints=80, activeCompressionChunkController=None,
             completeR104a2=False, currentR104a2Drafts=[],
             planSha256=sha256((ROOT / 'docs/PURE_MATH_ROUNDS.md').read_bytes()).hexdigest(),
             nextConcreteAction='Finish R10.4a2: instantiate exact target/alphabet/row layout and full trace certificate; prove certificate/score-table transport and actual computed-profile admission. Reuse all 80 checked endpoints and numeric kernel chunks. No round closes on numeric-table origin evidence alone.',
             currentR104a2Component={'receipt': RECEIPT, 'endpoints': 80, 'modules': 18,
                                     'componentOnly': True, 'completeR104a2': False,
                                     'numericProfileSeparationKernelChecked': True,
                                     'exactFixtureProfileOriginProved': False,
                                     'sourceCompilerSeconds': r['sourceCompilerSeconds'],
                                     'querySeconds': r['exactNameAxiomQuery']['seconds']},
             currentR104a2RemainingGateIds=['D1-concrete-layout-and-trace', 'D2-actual-profile-admission-transport'])
state['currentR104aProgress']['P15'] = 'Actual codec closed in R10.4a1; 80-name R10.4a2 component passes including scoring/minima/rank/beam/certificate proofs and all 44 numeric profile rows. Concrete full certificate/actual profile admission remains open.'
if RECEIPT not in state['currentR10ComponentReceipts']:
    state['currentR10ComponentReceipts'].append(RECEIPT)
path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(componentPublished=True, completeR104a2=False, next='R10.4a2', remainingRounds=12)))

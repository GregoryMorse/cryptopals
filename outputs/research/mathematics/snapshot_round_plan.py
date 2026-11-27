"""Retain/verify the current detailed pure-mathematics plan; no challenge imports."""
from __future__ import annotations

from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / 'docs/benchmarks/pure-math-round-plan-checkpoint.json'
STATE_PATH = ROOT / 'outputs/research/mathematics/controller-wip.json'
PROJECTION = [
    'planSha256', 'nextExecutionRound', 'remainingExecutionRounds',
    'executionRoundIds', 'provisionalFocusedHours', 'paperInventoryIds',
    'completedR9ExecutionRounds', 'completeR101', 'completeR102', 'completeR103', 'completedR10ExecutionRounds',
    'completeR104a1', 'completeR104a2', 'completeR104a',
    'remainingExecutionWorkUnits', 'executionWorkUnitsByRound', 'nextExecutionTask',
    'registeredExecutionWorkUnits', 'completedWithinCurrentRoundTasks',
    'completeR104b2',
    'completeR104b3',
    'completeR104b4',
    'completeR104b5', 'completeR104b6', 'completeR104b',
    'executionContractsSha256',
    'currentMathematicalSubstep', 'currentUnitCheckedSubsteps',
    'nextConcreteAction', 'planRevision', 'currentMD4ImmediateNextStep',
    'nextInternalMathematicalTask', 'nextInternalTask',
]
PIN_PATHS = [
    'docs/PURE_MATH_ROUNDS.md', 'docs/PURE_MATH_NEXT.md', 'docs/PURE_MATH_ROUNDS_HISTORY.md',
    'docs/PURE_MATH_EXECUTION.md', 'scripts/render_pure_math_execution_plan.py',
    'docs/MATHEMATICS_FINISH_ROUNDS.md', 'docs/benchmarks/mathematics-finish-rounds.json',
    'docs/MATH_60_66_PRIORITY.md',
    'docs/benchmarks/mathematics-finish-rounds-amendments.json',
    'scripts/render_mathematics_finish_rounds.py', 'scripts/check_mathematics_finish_rounds.py',
    'scripts/check_pinned_math_evidence.py', 'docs/PADDING47_EVIDENCE_REPLAY.md',
    'docs/PADDING47_SAMPLER_WORK.md', 'docs/benchmarks/padding-bounded-sampler-math-proofs.json',
    'docs/PADDING47_JOINT_SAMPLER_WORK.md', 'docs/benchmarks/padding-sampler-joint-math-proofs.json',
    'docs/CHALLENGE_SET4_ENTRY_WORK.md', 'docs/CHALLENGE_SET4_D25_ACCEPTANCE.md',
    'docs/benchmarks/challenge-set4-d25-entry-math-proofs.json',
    'docs/MATHEMATICAL_GAPS.md', 'docs/REMAINING_GAPS.md',
    'docs/SCHOOF_COUNTER_COST_GAPS.md', 'docs/RESEARCH_PAPERS.md',
    'docs/SEA_CONTROLLER_WORK.md', 'docs/CURVE_AUXILIARY_SHARP_WORK.md',
    'docs/benchmarks/curve-auxiliary-sharp-source-checkpoint.json',
    'scripts/check_pure_math_round_plan.py',
    'docs/benchmarks/pure-math-work-unit-status.json',
    'docs/benchmarks/pure-math-execution-contracts.json',
    'docs/COLLISION_DYNAMIC_DIAMOND_PLAN.md', 'docs/PAPER_SCOPE_P16_P18_WORK.md',
    'docs/COLLISION_PROBABILITY_NATIVE_HANDOFF.md',
    'docs/MD4_PAPER_SCOPE_WORK.md',
    'docs/MD4_PRIMARY_VERSION_REVIEW.md',
    'outputs/research/mathematics/md4-version-comparison-wip.json',
    'outputs/research/mathematics/snapshot_round_plan.py',
]


def digest(path: str) -> str:
    return sha256((ROOT / path).read_bytes()).hexdigest()


def load(path: Path) -> dict:
    return json.loads(path.read_text(encoding='utf8'))


def main() -> None:
    assert len(sys.argv) == 2 and sys.argv[1] in ('write', 'verify')
    mode = sys.argv[1]
    check = runpy.run_path(str(ROOT / 'scripts/check_pure_math_round_plan.py'))['check']
    report = check()
    state = load(STATE_PATH)
    assert state['planSha256'] == digest('docs/PURE_MATH_ROUNDS.md')
    assert state['executionContractsSha256'] == digest('docs/benchmarks/pure-math-execution-contracts.json')
    assert state['remainingExecutionRounds'] == report['remainingExecutionRounds']
    assert state['executionRoundIds'] == [row['round'] for row in report['roundContracts']]
    assert state['provisionalFocusedHours'] == report['focusedHours']
    assert state['remainingExecutionWorkUnits'] == report['remainingExecutionWorkUnits']
    assert state['registeredExecutionWorkUnits'] == report['registeredExecutionWorkUnits']
    assert state['completedWithinCurrentRoundTasks'] == report['checkedWithinOpenRounds']
    assert state['executionWorkUnitsByRound'] == {row['round']: len(row['workUnitIds']) for row in report['roundContracts']}
    assert state['nextExecutionTask'] == report['nextExecutionTask']
    assert state['nextExecutionTask'] in state['nextConcreteAction']
    assert state['nextExecutionTask'] in state['planRevision']
    assert state['nextInternalMathematicalTask'] == state['nextInternalTask']
    assert (state['nextInternalTask'] == state['currentMathematicalSubstep'] or
            state['nextInternalTask'].startswith(state['currentMathematicalSubstep'] + '.'))
    contracts = load(ROOT / 'docs/benchmarks/pure-math-execution-contracts.json')
    assert state['currentMathematicalSubstep'] == contracts['currentInternalTask']
    assert state['currentUnitCheckedSubsteps'] == [
        step['id'] for step in contracts['currentUnitSubsteps'] if step['status'] == 'checked']
    projection = {key: state[key] for key in PROJECTION}
    snapshot = load(TARGET) if mode == 'verify' else None
    component_path = state['currentReceipt'] if snapshot is None else snapshot['currentMathematicalComponentReceipt']
    proof_map = state['currentProofMap'] if snapshot is None else snapshot['currentMathematicalProofMap']
    pins = {path: digest(path) for path in [*PIN_PATHS, component_path, proof_map]}
    component = load(ROOT / component_path)
    assert component['passed'] and not component['completeGoal']
    for path, expected in component['reservedSourceSha256'].items():
        assert digest(path) == expected, path
    if mode == 'write':
        assert state['liveOwnedProcess'] is None, 'Record/finish the live compiler first'
        snapshot = dict(
            **report, recordedAtUtc=datetime.now(UTC).isoformat(),
            plan='docs/PURE_MATH_ROUNDS.md', nextExecutionRound=state['nextExecutionRound'],
            statePlanningProjection=projection, sourceSha256=pins,
            sourceCheckpointCommit=subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
            milestoneRemainingExecutionRounds={
                milestone: sum(round_id.startswith(milestone + '.') for round_id in state['executionRoundIds'])
                for milestone in ['R9', 'R10', 'R11']
            },
            currentMathematicalComponentReceipt=component_path,
            currentMathematicalProofMap=proof_map,
            reservedSourceSha256=component['reservedSourceSha256'],
            completeR8=True, completeR91=True, completeR92a=True,
            completeR92b=state.get('completeR92b', False),
            completeR93=state.get('completeR93', False),
            completeR94=state.get('completeR94', False),
            completeR95=state.get('completeR95', False),
            completeR9=state.get('completeR9', False),
            completeR101=state.get('completeR101', False),
            completeR102=state.get('completeR102', False),
            completeR103=state.get('completeR103', False),
            completeR104a1=state.get('completeR104a1', False),
            completeR104a2=state.get('completeR104a2', False),
            completeR104a=state.get('completeR104a', False),
            completeR104b=state.get('completeR104b', False),
            completeMathematics=False, completeGoal=False,
        )
        TARGET.write_text(json.dumps(snapshot, indent=2) + '\n', encoding='utf8')
    else:
        for key, value in report.items():
            assert snapshot[key] == value, ('plan report', key)
        assert snapshot['statePlanningProjection'] == projection
        assert snapshot['sourceSha256'] == pins
        assert snapshot['reservedSourceSha256'] == component['reservedSourceSha256']
        assert snapshot['milestoneRemainingExecutionRounds'] == {
            milestone: sum(round_id.startswith(milestone + '.') for round_id in state['executionRoundIds'])
            for milestone in ['R9', 'R10', 'R11']
        }
        assert snapshot['nextExecutionRound'] == state['nextExecutionRound']
        assert snapshot['completeR92b'] == state.get('completeR92b', False)
        assert snapshot['completeR93'] == state.get('completeR93', False)
        assert snapshot['completeR94'] == state.get('completeR94', False)
        assert snapshot['completeR95'] == state.get('completeR95', False)
        assert snapshot['completeR9'] == state.get('completeR9', False)
        assert snapshot['completeR101'] == state.get('completeR101', False)
        assert snapshot['completeR102'] == state.get('completeR102', False)
        assert snapshot['completeR103'] == state.get('completeR103', False)
        assert snapshot['completeR104a1'] == state.get('completeR104a1', False)
        assert snapshot['completeR104a2'] == state.get('completeR104a2', False)
        assert snapshot['completeR104a'] == state.get('completeR104a', False)
        assert snapshot['completeR104b'] == state.get('completeR104b', False)
        assert not snapshot['completeMathematics'] and not snapshot['completeGoal']
    print(json.dumps(dict(
        verified=mode == 'verify', written=mode == 'write',
        rounds=report['remainingExecutionRounds'], inputAnchorFiles=report['inputAnchorFiles'],
        explicitExitChecks=report['explicitExitChecks'], paperIds=report['paperInventoryIds'],
        focusedHours=report['focusedHours'], nextExecutionRound=state['nextExecutionRound'],
        completeMathematics=False,
    )))


if __name__ == '__main__':
    main()

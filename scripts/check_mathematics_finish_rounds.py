"""Check finish-round coverage, dependencies and accepted evidence; no native imports."""
from hashlib import sha256
import json
from pathlib import Path
import runpy

ROOT = Path(__file__).resolve().parents[1]


def check():
    data = json.loads((ROOT / 'docs/benchmarks/mathematics-finish-rounds.json').read_text(encoding='utf8'))
    contracts = json.loads((ROOT / 'docs/benchmarks/pure-math-execution-contracts.json').read_text(encoding='utf8'))
    state = json.loads((ROOT / 'outputs/research/mathematics/controller-wip.json').read_text(encoding='utf8'))
    assert data['scopeKind'] == 'pure-mathematics' and data['planningOnly']
    assert data['doesNotAcceptPendingProofs'] and not data['completeMathematics']
    assert data['parentAcceptanceRounds'] == contracts['roundOrder']
    assert data['parentPendingUnits'] == [r['task'] for r in contracts['workUnits']]
    accepted = json.loads((ROOT / 'docs/benchmarks/challenge-mathematics-1-66.json').read_text(encoding='utf8'))
    assert accepted['passed'] and data['acceptedOrderedChallengeIds'] == accepted['acceptedChallengeIds']
    assert data['acceptedOrderedChallengeIds'] == list(range(1, len(data['acceptedOrderedChallengeIds']) + 1))
    rows = data['rounds']
    assert [r['id'] for r in rows] == [f'F{i:02}' for i in range(29)]
    pending = [r for r in rows if r['status'] == 'pending']
    assert data['nextRound'] == pending[0]['id'] and data['remainingExecutionRounds'] == len(pending)
    assert [challenge for r in rows for challenge in r['challenges']] == list(range(25, 67))
    assert [r['challenges'] for r in rows if len(r['challenges']) == 1] == [[i] for i in range(55, 67)]
    known, owners = set(), set()
    protected = state['protectedSourceSha256']
    for row in rows:
        assert set(row['dependsOn']) <= known
        assert row['ownerUnits'] and set(row['ownerUnits']) <= set(data['parentPendingUnits'])
        owners.update(row['ownerUnits'])
        assert len(row['exit']) >= 100 and len(row['actions']) >= 3 and len(row['rejectIf']) >= 2
        assert all(len(action) >= 60 for action in row['actions'])
        assert row['outputs'] and len(row['completion']) >= 100
        for path in row['inputEvidence']:
            assert path not in protected and (ROOT / path).is_file(), path
        assert row['status'] in ['pending', 'checked']
        if row['status'] == 'checked':
            path = ROOT / row['receipt']
            assert sha256(path.read_bytes()).hexdigest() == row['receiptSha256']
            accepted = json.loads(path.read_text(encoding='utf8'))
            assert accepted['passed'] and accepted[row['acceptanceField']] and not accepted['completeGoal']
        else:
            assert not row.get('receipt'), 'A planned output is not accepted evidence'
        known.add(row['id'])
    assert owners == set(data['parentPendingUnits'])
    for path, expected in data['reusedEvidenceSha256'].items():
        assert path not in protected and sha256((ROOT / path).read_bytes()).hexdigest() == expected
        assert json.loads((ROOT / path).read_text(encoding='utf8'))['passed']
    for path, expected in protected.items():
        assert sha256((ROOT / path).read_bytes()).hexdigest() == expected
    renderer = runpy.run_path(str(ROOT / 'scripts/render_mathematics_finish_rounds.py'))['render']
    assert (ROOT / 'docs/MATHEMATICS_FINISH_ROUNDS.md').read_text(encoding='utf8') == renderer()
    return dict(passed=True, executionRounds=len(pending), checkedComponents=len(rows)-len(pending),
                mathematicalChallengeCoverage='25-66', acceptedOrderedRows=len(data['acceptedOrderedChallengeIds']),
                parentAcceptanceRounds=len(data['parentAcceptanceRounds']), parentUnits=len(owners),
                nextRound=data['nextRound'], planningIsNotProofAcceptance=True)


if __name__ == '__main__':
    print(json.dumps(check()))

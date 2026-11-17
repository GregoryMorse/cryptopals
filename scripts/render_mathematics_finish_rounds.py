"""Render the substantive finish rounds from their checked planning contract."""
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'docs/MATHEMATICS_FINISH_ROUNDS.md'


def render():
    data = json.loads((ROOT / 'docs/benchmarks/mathematics-finish-rounds.json').read_text(encoding='utf8'))
    pending = [r for r in data['rounds'] if r['status'] == 'pending']
    lines = ['# Finish all remaining mathematics: substantive execution rounds', '',
             f'Updated {data["date"]}. **{len(pending)} execution rounds remain; active next {data.get("activeNextRound", data["nextRound"])}.**', '',
             data['scope'], '', data['countingRule'], '', data['currentEvidence'], '',
             '## Execution and completion rules', '']
    if data.get('activeNextRound'):
        lines[4:4] = [f'**Active next round on resume: {data["activeNextRound"]}.** '
                      + 'User-deferred challenges: ' + ', '.join(map(str, data['deferredChallengeIds']))
                      + '; the contiguous prefix remains 1–46.', '']
    lines.extend(f'{i}. {rule}' for i, rule in enumerate(data['rules'], 1))
    lines.extend(['', '## Estimate and critical path', '', data['estimate'], '',
                  data['criticalPath'], '', '**Measured current checkpoint:** ' + data['measuredCheckpoint'], '',
                  '## Remaining work at a glance', '', data['executionPolicy']['roundMeaning'], '',
                  '| Execution | Round | Required result | Estimate class |',
                  '| ---: | --- | --- | --- |'])
    for row in pending:
        lines.append(f'| {row["executionOrdinal"]} | [{row["id"]}](#{row["id"].lower()}) | '
                     + row['executionSummary'] + ' | ' + row['estimateClass'] + ' |')
    lines.extend(['', '**Economical execution:** ' + data['executionPolicy']['economy'], '',
                  '**Resume/commit contract:** ' + data['executionPolicy']['resumeContract'], '',
                  '## Mathematical route risks requiring explicit resolution', '',
                  data['routeRiskRule'], ''])
    for risk in data['mathematicalRouteRisks']:
        lines.extend(['### ' + risk['id'] + ': ' + risk['title'], '',
                      '**Owner:** ' + risk['round'] + '. **State:** ' + risk['status'] + '.', '',
                      '**Exact remaining requirement:** ' + risk['requirement'], '',
                      '**Next investigation:** ' + risk['nextInvestigation'], '',
                      '**Accepted exit:** ' + risk['exit'], '',
                      '**Forecast:** ' + risk['forecast'], ''])
    lines.extend([
                  '## Sustained execution batches', '', data['batchRule'], '',
                  '| Push | Consecutive rounds | Accepted exit |', '| --- | --- | --- |'])
    for batch in data['executionBatches']:
        lines.append('| ' + batch['id'] + ' | ' + ', '.join(batch['rounds']) + ' | ' + batch['exit'] + ' |')
    lines.extend(['', '## Starting and finishing each round', ''])
    lines.extend(f'{i}. {step}' for i, step in enumerate(data['roundStartRunbook'], 1))
    lines.extend(['', '**Required progress report:** ' + data['progressReportContract'], ''])
    lines.extend(['', '## Ordered queue', '',
                  '| Round | Complete deliverable | Parent gate | State | Focused hours |',
                  '| --- | --- | --- | --- | ---: |'])
    for row in data['rounds']:
        lines.append(f'| [{row["id"]}](#{row["id"].lower()}) | {row["title"]} | '
                     + ', '.join(row['ownerUnits']) + ' | ' + row['status'] + ' | '
                     + (f'{row["planningFocusedHours"][0]:g}–{row["planningFocusedHours"][1]:g}' if row['status'] == 'pending' else 'accepted') + ' |')
    for row in data['rounds']:
        lines.extend(['', f'## {row["id"]}', '', f'**Deliverable:** {row["title"]}.', '',
                      '**Depends on:** ' + (', '.join(row['dependsOn']) or 'Accepted first-24 and paper receipts') + '.', '',
                      '**Exact mathematical/release exit:** ' + row['exit'], '',
                      '**Reuse:** ' + ', '.join(f'`{path}`' for path in row['inputEvidence']) + '.', '',
                      '**Numbered checkpoints:**', ''])
        lines.extend(f'{i}. **{row["id"]}.{i}:** {step}' for i, step in enumerate(row['actions'], 1))
        if row['status'] == 'pending':
            packet = row['executionPacket']
            lines.extend(['', '**Execution ordinal:** ' + str(row['executionOrdinal']) + ' of ' + str(len(pending)) + '.', '',
                          '**Remaining result:** ' + row['executionSummary'], '',
                          '**Estimate class:** ' + row['estimateClass'] + '.', '',
                          '**Work type:** ' + packet['workKind'] + '.', '',
                          '**Input domain:** ' + packet['domain'], '',
                          '**First concrete action:** ' + packet['firstAction'], '',
                          '**Numbered theorem/check obligations:**', ''])
            lines.extend(f'- **{item["id"]} ({item["status"]}):** {item["statement"]}'
                         for item in packet['obligations'])
            if packet['reuseResultBundleIds']:
                lines.extend(['', '**Accepted paper bundles to compose:** ' +
                              ', '.join('`' + value + '`' for value in packet['reuseResultBundleIds']) + '.', '',
                              '**Exact existing anchor declarations (inspect signatures first):**', ''])
                lines.extend('- `' + name + '`' for name in packet['exactReuseAnchorNames'])
            lines.extend(['', '**Specific false-closure check:** ' + packet['principalFalseClosure'], '',
                          '**Packet acceptance:** ' + packet['acceptance']])
        if row.get('checkedPartialEvidence'):
            lines.extend(['', '**Checked partial dependencies; parent remains pending:**', ''])
            lines.extend('- `' + item['receipt'] + '` (' + str(item['checkedExactNames']) +
                         ' exact names; `' + item['acceptanceField'] + '`).'
                         for item in row['checkedPartialEvidence'])
        if row.get('remainingC2Tasks'):
            lines.extend(['', '**C2 task register; the first unchecked dependency controls advancement:**', ''])
            lines.extend('- **' + task['id'] + ' (' + task['status'] + '):** ' + task['statement']
                         for task in row['remainingC2Tasks'])
        if row.get('internalWorkOrder'):
            lines.extend(['', '**Concrete remaining work order within this round:**', ''])
            for step in row['internalWorkOrder']:
                lines.append(str(step['order']) + '. **' + step['id'] + ':** ' + step['deliverable']
                             + ' **Exit:** ' + step['exit'])
        if row['status'] == 'pending':
            low, high = row['planningFocusedHours']
            lines.extend(['', f'**Working budget:** {low:g}–{high:g} focused hours, conditional on accepted theory reuse. Build waiting is separate.', '',
                          '**Principal review risk:** ' + row['reviewRisk'], '',
                          '**Build/verification boundary:** ' + row['buildBoundary']])
        lines.extend(['', '**Reject acceptance if:**', ''])
        lines.extend('- ' + condition for condition in row['rejectIf'])
        lines.extend(['', '**Evidence:** ' + ', '.join(f'`{path}`' for path in row['outputs']) + '.', '',
                      '**Completion/continuation:** ' + row['completion'], ''])
        if row['status'] == 'checked':
            lines.extend(['**Accepted component:** ' + row['receipt'] +
                          ' (`' + row['acceptanceField'] + '`).', ''])
    lines.extend(['## Reproduction', '', '```text',
                  'python -X utf8 scripts/check_mathematics_finish_rounds.py',
                  'python -X utf8 scripts/render_mathematics_finish_rounds.py verify',
                  'python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify',
                  '```', '', 'Planning checks establish schedule coverage and evidence identity; they do not prove pending mathematics.', ''])
    return '\n'.join(lines)


if __name__ == '__main__':
    assert sys.argv[1] in ['write', 'verify']
    content = render()
    if sys.argv[1] == 'write':
        TARGET.write_text(content, encoding='utf8')
    else:
        assert TARGET.read_text(encoding='utf8') == content
    print(json.dumps(dict(passed=True, mode=sys.argv[1], document='docs/MATHEMATICS_FINISH_ROUNDS.md')))

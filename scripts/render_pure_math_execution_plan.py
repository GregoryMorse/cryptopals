"""Render the complete pending mathematical contracts as readable instructions."""
from decimal import Decimal
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
TARGET = ROOT / 'docs/PURE_MATH_EXECUTION.md'


def render() -> str:
    contracts = json.loads((ROOT / 'docs/benchmarks/pure-math-execution-contracts.json').read_text(encoding='utf8'))
    finish = json.loads((ROOT / contracts['finishRoundSchedule']).read_text(encoding='utf8'))
    rows = contracts['workUnits']
    plan = (ROOT / contracts['plan']).read_text(encoding='utf8')
    titles = dict(re.findall(r'^### (R\d[^ ]*) [—–-] ([^\n]+)', plan, re.M))
    action_count = sum(len(row['executionSteps']) for row in rows)
    proof_rounds = [packet for row in rows for repair in row.get('requiredMathematicalRepairs', [])
        for packet in repair['rounds'] if packet['status'] == 'pending']
    repair_actions = sum(len(packet.get('executionSteps', [])) for packet in proof_rounds)
    lines = [
        '# Complete remaining mathematics: agent execution instructions', '',
        'This readable schedule is generated from the [execution contracts](benchmarks/pure-math-execution-contracts.json).',
        'The [round plan](PURE_MATH_ROUNDS.md) defines the acceptance register; the',
        '[status register](benchmarks/pure-math-work-unit-status.json) preserves completed units.',
        'This schedule covers the entire pending pure-mathematics and publication lane,',
        'including required repairs discovered while checking a paper subset. It does',
        'not authorize native protocol/oracle work or new population-law research.', '',
        contracts['executionException']['focus'], '',
        f'**{len(contracts["roundOrder"])} acceptance rounds / {len(rows)} pending units / {action_count} ordered actions.**',
        f'**Included proof repairs: {len(proof_rounds)} internal rounds / {repair_actions} additional detailed actions.**',
        f'**Start at {contracts["currentInternalTask"]}.** Finish each unit before its successor.',
        'A round ends at its accepted artifact and commit, not at a helper lemma,',
        'compiler call, short turn or context boundary. Continue consecutive rounds.', '',
        'The [substantive finish rounds](MATHEMATICS_FINISH_ROUNDS.md) expand the',
        f'remaining challenge work into {finish["remainingExecutionRounds"]} ordered execution rounds inside these',
        'seven acceptance gates. Every challenge 55-66 has a dedicated round.',
        f'Next substantive round: {finish["nextRound"]}. Checked components retain their own receipts.', '',
        'Use the numbered [remaining-work board](MATHEMATICS_FINISH_ROUNDS.md#remaining-work-at-a-glance)',
        'for the 22 full-result exits and its four explicit mathematical route-risk cards.',
        'The 67 pending theorem/release obligations are internal checkpoints, not extra rounds.',
        'A conditional reuse allowance is not a forecast for an unresolved theorem.', '',
        '## Fixed operating rules', '',
        '1. Read the current contract and its existing input anchors. Check the live-process',
        '   controller before compiling. Reuse accepted exact-source receipts; do not',
        '   rediscover or rebuild unchanged constructions.',
        '2. Inspect actual theorem signatures, including every domain, guard and law.',
        '   A general claim needs a general theorem, not just a successful fixture.',
        '   Mathematical algorithm refinement is required; AST/compiler verification is not.',
        '3. Keep manual proof routes and efficient library/reference routes distinct.',
        '   Retain and check both routes in the authorized isolated arithmetic evidence.',
        '4. For each stochastic claim retain its whole bad event, sampling/dependence',
        '   law, constants, finite cap and union allocation. Include rejection, no answer,',
        '   calibration, exhaustion and fallback failures whenever applicable. Require',
        '   total failure at most 2^-128 under visible premises. A deterministic source',
        '   instead proves its bad event empty on the admitted domain.',
        '5. An evidenced missing required result gets a quantified theorem/domain, missing',
        '   premise, reusable dependencies, affected gate, bounded repair and revised',
        '   allowance. Repair it before acceptance. Do not hide it in a scope exclusion',
        '   or delegate required pure mathematics as native interpretation.',
        '6. Use Lean 4.35.0-rc3 and one owned compiler. Prefer 2048 MiB; retain failure',
        '   or identical-import baseline evidence before a justified larger cap. Never',
        '   edit a live compiler\'s source/import closure. Observe process termination.',
        '7. Commit each coherent checked package and every complete acceptance gate.',
        '   Resume the same frontier after context loss; preserve exact evidence and',
        '   unfinished statements. Do not include protected delegated drafts.',
        '8. The final fresh combined source/name/axiom build belongs to R11. Until then,',
        '   distinguish reused component checks, receipt unions and candidate inventories',
        '   from a new publication count. The published baseline remains 8,691.', '',
        '## Estimates and review risks', '',
        'The allowances combine base audit/edit work, conditional on proof reuse,',
        'and explicitly named new-proof reserves. They are low-confidence planning',
        'allowances, not measured effort or a completion deadline. Unlisted new',
        'mathematics is not silently included. Forecast build waits at R10.5/R11.1.',
        'Record compiler seconds, retries and waiting separately.', '',
        '| Round | Pending units | Focused hours including named repairs |',
        '| --- | ---: | ---: |',
    ]
    for round_id in contracts['roundOrder']:
        selected = [row for row in rows if row['round'] == round_id]
        hours = [sum(Decimal(str(row['focusedHours'][i])) for row in selected) for i in range(2)]
        lines.append(f'| {round_id} | {len(selected)} | {hours[0]:g}–{hours[1]:g} |')
    hours = contracts['provisionalFocusedHours']
    lines.extend([
        f'| **Total** | **{len(rows)}** | **{hours[0]}–{hours[1]} plus build waits** |', '',
        'The highest review risks are a missing RC4 failure event; hidden sign, order',
        'or lattice separation premises; finite-field rank/factorization exceptional',
        'cases; and a challenge-level union that omits an applicable failure event.',
        'Those trigger a named repair, never a weakened acceptance target. RC4 keeps',
        'the user-approved population hypothesis and cached evidence; no exhaustive',
        'experiment is scheduled. Closed Schoof/SEA constructions are reused unless',
        'exact contrary evidence identifies a required omission.', '',
        '## Completion campaign', '',
        contracts['completionCampaign']['objective'], '',
        f'The first {len(contracts["completionCampaign"]["mathematicalAcceptanceRounds"])} rounds finish mathematical scope, recovery, probability and',
        'complexity acceptance. The five R11 rounds then register, freshly build and',
        'publish that same mathematical state. These remain the existing',
        f'{len(contracts["roundOrder"])} acceptance rounds; their {len(rows)} units are not additional rounds.', '',
        '| Round | Ordered units | Concrete accepted exit |',
        '| --- | --- | --- |',
    ])
    for gate in contracts['completionCampaign']['rounds']:
        lines.append(f'| {gate["round"]} | ' + ', '.join(gate['units']) + ' | ' + gate['exit'] + ' |')
    lines.extend([
        '', '## Coverage of the remaining mathematical work', '',
        'These rows assign every remaining scope/composition and release check',
        'to its owner units. Checked constructions remain exact inputs until their',
        'containing review passes. Reuse is expected, but any evidenced missing',
        'required theorem must be repaired before its gate closes. The last row',
        'covers verification and publication of the same mathematical sources.', '',
        '| Obligation | Ordered owner units | Required acceptance |',
        '| --- | --- | --- |',
    ])
    for coverage in contracts['completionCampaign']['remainingCoverage']:
        lines.append(f'| {coverage["obligation"]} | ' + ', '.join(coverage['units']) + ' | ' + coverage['acceptance'] + ' |')
    completed_coverage = contracts['completionCampaign'].get('completedCoverage', [])
    if completed_coverage:
        lines.extend(['', '**Completed mathematical families:**', ''])
        for coverage in completed_coverage:
            lines.append(f'- {coverage["obligation"]}: accepted in ' + ', '.join(coverage['units']) +
                f'; [{coverage["receipt"]}]({coverage["receipt"].removeprefix("docs/")}).')
    lines.extend([
        '', '**Accepted theory to reuse:**', '',
    ])
    for package in contracts['completionCampaign']['reusePackages']:
        path = package['receipt']
        lines.append(f'- {package["scope"]}: [{path}]({path.removeprefix("docs/")}). {package["boundary"]}')
    lines.extend(['', '**Execution discipline:**', ''])
    lines.extend('- ' + rule for rule in contracts['completionCampaign']['executionRules'])
    lines.extend([
        '', '**At every complete round exit report:** ' + ', '.join(contracts['completionCampaign']['exitReportFields']) + '.', '',
        'The focused-hour allowance includes the listed new-proof reserves and',
        'assumes reuse elsewhere. Further unregistered mathematics and build waits are excluded.',
        'Do not report it as a completion deadline. Required new mathematics gets',
        'a named, quantified repair at its current gate; accepted work stays accepted.', '',
        '## Current component and next action', '',
        f'The current work unit is **{contracts["currentUnitTask"]}**. Its internal',
        'steps below do not replace or close the registered acceptance unit.', '',
    ])
    for step in contracts['currentUnitSubsteps']:
        lines.extend([f'**{step["id"]} ({step["status"]}):** {step["action"]}', ''])
        component = step.get('checkedComponent')
        if component:
            lines.extend([
                f'Checked component: [{component["receipt"]}]({component["receipt"].removeprefix("docs/")}).',
                'Its exact acceptance field and fingerprint are pinned in the contracts.', '',
            ])
        if step.get('repairProgress'):
            progress = step['repairProgress']
            lines.extend([
                'Repair packages already checked: ' + ', '.join(progress['checked']) + '.',
                '**Next bounded action:** ' + progress['nextAction'], '',
            ])
    lines.extend(['## Ordered round instructions', ''])
    affine = rows[0].get('affineCompletionRepair')
    if affine:
        lines.extend([
            '## Required affine completion repair', '',
            f'**{affine["id"]} ({affine["status"]}):** {affine["statement"]}', '',
            f'Detailed packets: [{affine["worksheet"]}]({affine["worksheet"].removeprefix("docs/")}).',
            f'Remaining focused allowance: {affine["focusedHours"][0]}–{affine["focusedHours"][1]} hours; already included above.', '',
        ])
    operands = rows[0].get('uniformOperandRepair')
    if operands:
        lines.extend([
            '## Required primitive-operand counting repair', '',
            f'**{operands["id"]} ({operands["status"]}):** {operands["statement"]}', '',
            f'Detailed packets: [{operands["worksheet"]}]({operands["worksheet"].removeprefix("docs/")}).',
            f'Remaining reserve: {operands["focusedHours"][0]}–{operands["focusedHours"][1]} focused hours, included above.', '',
        ])
    for round_id in contracts['roundOrder']:
        lines.extend([f'### {round_id} — {titles[round_id]}', ''])
        gate = next(gate for gate in contracts['completionCampaign']['rounds'] if gate['round'] == round_id)
        lines.extend(['**Whole-round finish target:** ' + gate['exit'], '', '**Questions that must be resolved before acceptance:**', ''])
        lines.extend('- ' + question for question in gate['proofQuestions'])
        lines.append('')
        for row in rows:
            if row['round'] != round_id:
                continue
            lower, upper = row['focusedHours']
            lines.extend([f'#### {row["task"]}', '',
                '**Dependency:** ' + ', '.join(f'`{value}`' for value in row['dependsOn']) + '.', '',
                f'**Allowance{" including named repair" if row.get("requiredMathematicalRepairs") else " conditional on reuse"}:** {lower}–{upper} focused hours.', '',
                '**Existing inputs:** ' + ', '.join(f'`{path}`' for path in row['inputAnchors']) + '.', '',
                '**Precise finish target:** ' + row['finishTarget'], '',
                '**Required mathematical or publication obligations:**', ''])
            lines.extend('- ' + value for value in row['requiredStatements'])
            for repair in row.get('requiredMathematicalRepairs', []):
                low, high = repair['focusedHours']
                lines.extend(['', f'**Remaining repair {repair["id"]} ({repair["status"]}):** {low}–{high} hours are included above; checked rounds are retired.',
                    f'Exact domains, proof route and exit evidence: [{repair["worksheet"]}]({repair["worksheet"].removeprefix("docs/")}).', '',
                    '| Internal packet | State | Required statement | Initial hours |', '| --- | --- | --- | ---: |'])
                for packet in repair['rounds']:
                    lo, hi = packet['focusedHours']
                    lines.append(f'| {packet["id"]} | {packet["status"]} | {packet["statement"]} | {lo}–{hi} |')
                for packet in repair['rounds']:
                    if packet['status'] == 'checked':
                        path = packet['receipt']
                        lines.extend(['', f'Checked {packet["id"]}: [{path}]({path.removeprefix("docs/")}).'])
                    elif packet.get('executionSteps'):
                        lines.extend(['', f'**{packet["id"]}: concrete remaining repair steps**', ''])
                        for step in packet['executionSteps']:
                            state = step.get('status', 'pending')
                            lines.append(f'{step["step"]}. **{state}:** {step["action"]}')
                            if state == 'checked':
                                path = step['receipt']
                                lines.append(f'   Evidence: [{path}]({path.removeprefix("docs/")}).')
                        lines.extend(['', '**Repair validation:** ' + packet['validation'], '',
                            '**Planned repair evidence:** ' + ', '.join(f'`{path}`' for path in packet['plannedEvidence']) + '.'])
                    coverage = packet.get('representativeCoverageRepair')
                    packages = packet.get('mathematicalPackages', [])
                    if packages and packet['status'] != 'checked':
                        lines.extend(['', '**Bounded mathematical packages, included in this repair reserve:**', '',
                            '| Package | Exact exit | Focused hours |', '| --- | --- | ---: |'])
                        for package in packages:
                            lo, hi = package['hours']
                            lines.append(f'| {package["id"]} | {package["action"]} | {lo}–{hi} |')
                    if coverage and packet['status'] != 'checked':
                        lines.extend(['', f'**{coverage["id"]}: bounded coverage correction**', '',
                            coverage['statement'], '',
                            '| Step | Required exit | Hours already included |',
                            '| --- | --- | ---: |'])
                        for step in coverage['steps']:
                            lo, hi = step['hours']
                            lines.append(f'| {coverage["id"]}.{step["id"]} | {step["action"]} | {lo}–{hi} |')
                        lines.extend(['', 'Source checks are development evidence until the joined literal-name and',
                            'standard-axiom audit accepts the complete correction. No reserve is retired early.', ''])
                    packages = packet.get('remainingProducerPackages', [])
                    if packages and packet['status'] != 'checked':
                        lines.extend(['', '**After coverage: finish these packages in order within the original producer/work reserve.**', '',
                            'These are subdivisions of steps 4–5, not additional acceptance rounds or extra hours.', ''])
                        for package in packages:
                            lo, hi = package['hours']
                            lines.extend([f'**{package["id"]} — {package["title"]} ({lo}–{hi} focused hours).**', '',
                                '**Exact exit:** ' + package['exit'], '',
                                '**Execution:** ' + package['action'], '',
                                '**Validation:** ' + package['validation'], '',
                                '**Evidence:** ' + ', '.join(f'`{path}`' for path in package['evidence']) + '.', ''])
            reviews = row.get('orderedChallengeReview', [])
            if reviews:
                lines.extend(['', '**Ordered challenge review: subdivisions of D1, not extra acceptance rounds.**', '',
                    'Inspect one challenge at a time. These are pending disposition checks even',
                    'where their supporting mathematical components already pass. Preserve the',
                    'first unresolved challenge; a new required theorem receives a bounded repair',
                    'before proceeding. Reuse exact accepted evidence instead of restarting theory.', '',
                    '| Pass | Challenges in order | Required exit | State |', '| --- | --- | --- | --- |'])
                for review in reviews:
                    ids = review['challenges']
                    lines.append(f'| {review["id"]} | {ids[0]}–{ids[-1]} | {review["requiredExit"]} | {review["status"]} |')
                lines.extend(['', '**Mandatory checks for the advanced challenges:**', '',
                    '| Challenge | Specific mathematical acceptance check |', '| --- | --- |'])
                for item in row['advancedMathematicalChecks']:
                    lines.append(f'| {item["challenge"]} | {item["requiredCheck"]} |')
            lines.extend(['', '**Execute in order:**', ''])
            lines.extend(f'{step["step"]}. {step["action"]}' for step in row['executionSteps'])
            lines.extend(['', '**Validation:** ' + row['validation'], '',
                '**Reject closure if:**', ''])
            lines.extend('- ' + value for value in row['rejectClosureIf'])
            lines.extend(['', '**Planned output, not yet accepted:** ' + ', '.join(f'`{path}`' for path in row['plannedEvidence']) + '.', '',
                '**Commit/continuation:** ' + row['commitBoundary'], ''])
    lines.extend([
        '## Final exit and truthful handoff', '',
        'Close the mathematical workstream only after the 43-paper scope ledger,',
        'exactly 66 challenge rows, whole-failure allocations, supported cost domains,',
        'errata, fresh combined source/name/standard-axiom build and reproducible',
        'release/handoff all pass. Conditional hypotheses stay visible. The broader',
        '1-66 goal remains active if separately delegated parent obligations remain.', '',
        'To verify this schedule and the synchronized plan:', '', '```text',
        'python -X utf8 scripts/render_pure_math_execution_plan.py verify',
        'python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify',
        'python -X utf8 outputs/research/mathematics/validate_round_plan.py', '```', '',
    ])
    return '\n'.join(lines)


if __name__ == '__main__':
    assert sys.argv[1:] in (['write'], ['verify'])
    result = render()
    if sys.argv[1] == 'write':
        TARGET.write_text(result, encoding='utf8')
    else:
        assert TARGET.read_text(encoding='utf8') == result
    print(json.dumps(dict(passed=True, mode=sys.argv[1], plan=str(TARGET.relative_to(ROOT)))))

"""Check the remaining mathematics plan without importing challenge code."""
from __future__ import annotations

from decimal import Decimal
from pathlib import Path
import json
import re

ROOT = Path(__file__).resolve().parents[1]


def check_execution_contracts(ids, pending, allowances):
    path = ROOT / 'docs/benchmarks/pure-math-execution-contracts.json'
    contracts = json.loads(path.read_text(encoding='utf8'))
    import runpy
    render = runpy.run_path(str(ROOT / 'scripts/render_pure_math_execution_plan.py'))['render']
    assert (ROOT / 'docs/PURE_MATH_EXECUTION.md').read_text(encoding='utf8') == render()
    assert contracts['scope'] == 'pure-mathematics'
    assert contracts['status'] == 'planned-not-accepted'
    assert contracts['roundOrder'] == ids
    assert contracts['remainingAcceptanceRounds'] == len(ids)
    rows = contracts['workUnits']
    assert [row['task'] for row in rows] == pending
    assert contracts['remainingWorkUnits'] == len(rows)
    assert contracts['nextTask'] == pending[0]
    finish_schedule = contracts.get('finishRoundSchedule')
    assert finish_schedule == 'docs/benchmarks/mathematics-finish-rounds.json'
    finish_check = runpy.run_path(str(ROOT / 'scripts/check_mathematics_finish_rounds.py'))['check']()
    assert finish_check['passed'] and finish_check['parentUnits'] == len(rows)
    campaign = contracts['completionCampaign']
    assert campaign['scope'] == 'pure-mathematics'
    assert campaign['planningOnly'] and not campaign['acceptsAnyProofGate']
    campaign_acceptance = {
        'docs/benchmarks/lll-parameter-full-proofs.json':'completeP36R1',
        'docs/benchmarks/paper-scope-p25-p36.json':'completeR104c',
        'docs/benchmarks/paper-scope-p37-p41.json':'completeR104d',
        'docs/benchmarks/paper-scope-all-43.json':'completeR104e1',
    }
    assert campaign['basedOnReceipt'] in campaign_acceptance
    from hashlib import sha256
    evidence_path = ROOT / campaign['basedOnReceipt']
    assert sha256(evidence_path.read_bytes()).hexdigest() == campaign['basedOnReceiptSha256']
    evidence = json.loads(evidence_path.read_text(encoding='utf8'))
    assert evidence['passed'] and evidence[campaign_acceptance[campaign['basedOnReceipt']]] and not evidence['completeGoal']
    assert campaign['currentTask'] == contracts['currentInternalTask']
    assert [gate['round'] for gate in campaign['rounds']] == ids
    assert [unit for gate in campaign['rounds'] for unit in gate['units']] == pending
    for gate in campaign['rounds']:
        selected = [row for row in rows if row['round'] == gate['round']]
        assert gate['units'] == [row['task'] for row in selected]
        assert len(gate['exit']) >= 100
        assert len(gate['proofQuestions']) >= 2
        assert all(len(question) >= 80 for question in gate['proofQuestions'])
        planned = {file for row in selected for file in row['plannedEvidence']}
        assert gate['acceptanceEvidence'] and set(gate['acceptanceEvidence']) <= planned
        for component in gate.get('acceptedComponentEvidence', []):
            evidence_path = ROOT / component['receipt']
            assert sha256(evidence_path.read_bytes()).hexdigest() == component['sha256']
            accepted = json.loads(evidence_path.read_text(encoding='utf8'))
            assert accepted['passed'] and accepted[component['acceptanceField']] and not accepted['completeGoal']
    assert campaign['mathematicalAcceptanceRounds'] == [round_id for round_id in ids if round_id.startswith('R10.')]
    assert campaign['publicationRounds'] == [round_id for round_id in ids if round_id.startswith('R11.')]
    coverage = campaign['remainingCoverage']
    coverage_ids = [
        'computed-controller', 'field-ghash', 'affine-extension', 'factorization-rabin',
        'fault-arithmetic', 'paper-scope-errata', 'whole-failure', 'curve-complexity',
        'fresh-verification-release',
    ]
    completed_coverage = campaign.get('completedCoverage', [])
    assert len(coverage + completed_coverage) == len(coverage_ids)
    assert {row['id'] for row in coverage + completed_coverage} == set(coverage_ids)
    assert [row['id'] for row in coverage] == [item for item in coverage_ids if item not in {r['id'] for r in completed_coverage}]
    for row in completed_coverage:
        completed_owner = {
            'computed-controller': ('R10.4d.1','paper-scope-p37-p39','completeR104d1'),
            'field-ghash': ('R10.4d.1','paper-scope-p37-p39','completeR104d1'),
            'affine-extension': ('R10.4d.1','paper-scope-p37-p39','completeR104d1'),
            'factorization-rabin': ('R10.4d.2','paper-scope-p40-p41','completeR104d2'),
            'fault-arithmetic': ('R10.4d.2','paper-scope-p40-p41','completeR104d2'),
        }
        unit,receipt_name,flag = completed_owner[row['id']]
        assert row['units'] == [unit]
        assert row['receipt'] == 'docs/benchmarks/'+receipt_name+'.json'
        evidence_path = ROOT / row['receipt']
        assert sha256(evidence_path.read_bytes()).hexdigest() == row['receiptSha256']
        accepted = json.loads(evidence_path.read_text(encoding='utf8'))
        assert accepted['passed'] and accepted[flag] and not accepted['completeGoal']
        assert len(row['acceptance']) >= 160
        if row.get('scopeClarificationReceipt'):
            clarification = ROOT / row['scopeClarificationReceipt']
            assert sha256(clarification.read_bytes()).hexdigest() == row['scopeClarificationReceiptSha256']
            prior = json.loads(clarification.read_text(encoding='utf8'))
            baseline = json.loads((ROOT / 'docs/benchmarks/mathematics-first-proofs.json').read_text(encoding='utf8'))
            assert prior['passed'] and set(prior['theoremNames']) <= set(baseline['theoremNames'])
    assert set(unit for row in coverage for unit in row['units']) == set(pending)
    for row in coverage:
        assert len(row['obligation']) >= 30 and len(row['acceptance']) >= 160
        assert row['units'] and row['units'] == sorted(row['units'], key=pending.index)
        for anchor in row['inputAnchors']:
            assert (ROOT / anchor).is_file()
    assert len(campaign['reusePackages']) == 4
    for package in campaign['reusePackages']:
        path = ROOT / package['receipt']
        assert sha256(path.read_bytes()).hexdigest() == package['sha256']
        accepted = json.loads(path.read_text(encoding='utf8'))
        assert accepted['passed'] and not accepted['completeGoal']
        assert len(package['boundary']) >= 100
    assert len(campaign['executionRules']) >= 5
    assert all(len(rule) >= 80 for rule in campaign['executionRules'])
    assert campaign['exitReportFields'] == [
        'closed round and exact accepted statement', 'receipt and commit',
        'remaining assumptions and delegated premises', 'next unit and first action',
        'rounds and units remaining', 'revised focused allowance',
        'measured build time and remaining build forecast',
    ]
    protected = {
        'CSharp/Set8/Solution8_57.cs', 'Python/Set8/Solution8_57.py',
        'docs/benchmarks/subgroup57-host-routes.json',
        'scripts/check_subgroup57_routes.py', 'tests/test_set8.py',
        'lean/SubgroupHost57.lean',
    }
    for index, row in enumerate(rows):
        assert row['status'] == 'pending'
        assert len(row['finishTarget']) >= 140
        assert row['round'] == row['task'].rsplit('.', 1)[0]
        if index:
            assert row['dependsOn'] == [rows[index - 1]['task']]
        else:
            assert row['dependsOn'] == list(contracts['acceptedPrerequisites'])
            for file, expected in contracts['acceptedPrerequisites'].items():
                from hashlib import sha256
                assert sha256((ROOT / file).read_bytes()).hexdigest() == expected
                receipt = json.loads((ROOT / file).read_text(encoding='utf8'))
                assert receipt['passed'] and not receipt['completeGoal']
        assert len(row['requiredStatements']) >= 3
        assert all(len(claim) >= 60 for claim in row['requiredStatements'])
        assert row['rejectClosureIf'] and len(row['validation']) >= 60
        assert row['plannedEvidence'] and row['inputAnchors']
        procedure = row['executionSteps']
        assert len(procedure) >= 3, (row['task'], 'Missing ordered procedure')
        assert [step['step'] for step in procedure] == list(range(1, len(procedure) + 1))
        assert all(len(step['action']) >= 60 for step in procedure)
        assert len(row['commitBoundary']) >= 80
        assert not protected.intersection(row['inputAnchors'])
        assert not protected.intersection(row['plannedEvidence'])
        for file in row['inputAnchors']:
            resolved = (ROOT / file).resolve()
            assert resolved.is_relative_to(ROOT.resolve()) and resolved.is_file()
        for file in row['plannedEvidence']:
            assert (ROOT / file).resolve().is_relative_to(ROOT.resolve())
        lower, upper = map(lambda value: Decimal(str(value)), row['focusedHours'])
        assert 0 < lower <= upper
    for round_id, allowance in zip(ids, allowances, strict=True):
        selected = [row for row in rows if row['round'] == round_id]
        assert selected, round_id
        total = [sum(Decimal(str(row['focusedHours'][i])) for row in selected) for i in range(2)]
        assert total == list(map(Decimal, allowance)), (round_id, 'Contract allowance sum')
    if pending[0] == 'R10.4e.2' and rows[0].get('requiredMathematicalRepairs'):
        repairs = rows[0]['requiredMathematicalRepairs']
        repair_order=['S1-entry','S1-ecb','S2-entry','S3-entry','S4-entry','S5-group','R47-controller-completion']
        assert [r['id'] for r in repairs] == repair_order[:len(repairs)]
        assert len(repairs)<=len(repair_order)
        repair = repairs[0]
        assert repair['id'] == 'S1-entry' and (ROOT / repair['worksheet']).is_file()
        packet, = repair['rounds']
        assert packet['id'] == 'S1-R1' and len(packet['statement']) >= 160
        assert [p['id'] for p in packet['mathematicalPackages']] == ['E1','E4','E6']
        assert [p['step'] for p in packet['executionSteps']] == [1,2,3]
        for i in range(2):
            assert sum(Decimal(str(p['hours'][i])) for p in packet['mathematicalPackages']) == Decimal(str(packet['focusedHours'][i]))
            remaining = packet['focusedHours'][i] if packet['status'] == 'pending' else 0
            assert Decimal(str(repair['focusedHours'][i])) == Decimal(str(remaining))
            reserve = sum(Decimal(str(r['focusedHours'][i])) for r in repairs)
            assert Decimal(str(rows[0]['baseFocusedHours'][i])) + reserve == Decimal(str(rows[0]['focusedHours'][i]))
        if packet['status'] == 'checked':
            from hashlib import sha256
            assert repair['status'] == 'checked'
            evidence_path = ROOT / packet['receipt']
            assert sha256(evidence_path.read_bytes()).hexdigest() == packet['receiptSha256']
            evidence = json.loads(evidence_path.read_text(encoding='utf8'))
            assert evidence['passed'] and evidence['completeS1R1'] and not evidence['completeGoal']
            for step, field in zip(packet['executionSteps'], ['completeS1E1','completeS1E4','completeS1E6'], strict=True):
                assert step['status'] == 'checked' and step['acceptanceField'] == field
                step_path = ROOT / step['receipt']
                assert sha256(step_path.read_bytes()).hexdigest() == step['receiptSha256']
                accepted = json.loads(step_path.read_text(encoding='utf8'))
                assert accepted['passed'] and accepted[field] and not accepted['completeGoal']
        else:
            assert packet['status'] == repair['status'] == 'pending'
        if len(repairs) >= 2:
            repair = repairs[1]
            assert (ROOT / repair['worksheet']).is_file()
            packet, = repair['rounds']
            assert packet['id'] == 'S1-R2' and len(packet['statement']) >= 160
            assert [step['step'] for step in packet['executionSteps']] == [1,2,3]
            assert packet['status'] == repair['status']
            assert repair['focusedHours'] == (packet['focusedHours'] if packet['status'] == 'pending' else [0,0])
            if packet['status'] == 'checked':
                evidence_path = ROOT / packet['receipt']
                assert sha256(evidence_path.read_bytes()).hexdigest() == packet['receiptSha256']
                evidence = json.loads(evidence_path.read_text(encoding='utf8'))
                assert evidence['passed'] and evidence['completeS1R2'] and not evidence['completeGoal']
                fields=['wholeManualNestedPairCount','completeStreamingInsertionRankAndStableTies','completeFirstEightMathematicalDispositions']
                for step,field in zip(packet['executionSteps'],fields,strict=True):
                    assert step['status']=='checked' and step['acceptanceField']==field
                    step_path=ROOT/step['receipt']
                    assert sha256(step_path.read_bytes()).hexdigest()==step['receiptSha256']
                    accepted=json.loads(step_path.read_text(encoding='utf8'))
                    assert accepted['passed'] and accepted[field] and not accepted['completeGoal']
        if len(repairs)>=3:
            repair=repairs[2]
            assert (ROOT/repair['worksheet']).is_file()
            packet,=repair['rounds']
            assert packet['id']=='S2-R1' and repair['status']==packet['status']
            assert [p['id'] for p in packet['mathematicalPackages']]==['D12','D14']
            for i in range(2):
                assert sum(Decimal(str(p['hours'][i])) for p in packet['mathematicalPackages'])==Decimal(str(packet['focusedHours'][i]))
            assert repair['focusedHours']==(packet['focusedHours'] if packet['status']=='pending' else [0,0])
            if packet['status']=='checked':
                path=ROOT/packet['receipt']
                assert sha256(path.read_bytes()).hexdigest()==packet['receiptSha256']
                receipt=json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt['completeS2R1'] and not receipt['completeGoal']
                fields=['completeD12','completeD14','completeSecondEightMathematicalDispositions']
                for step,field in zip(packet['executionSteps'],fields,strict=True):
                    assert step['status']=='checked' and step['acceptanceField']==field
                    path=ROOT/step['receipt']
                    assert sha256(path.read_bytes()).hexdigest()==step['receiptSha256']
                    receipt=json.loads(path.read_text(encoding='utf8'))
                    assert receipt['passed'] and receipt[field] and not receipt['completeGoal']
        if len(repairs)>=4:
            repair=repairs[3];packet,=repair['rounds']
            assert repair['id']=='S3-entry' and (ROOT/repair['worksheet']).is_file()
            assert packet['id']=='S3-R1' and repair['status']==packet['status']
            assert [p['id'] for p in packet['mathematicalPackages']]==['D17','D19','D21']
            for i in range(2):
                assert sum(Decimal(str(p['hours'][i])) for p in packet['mathematicalPackages'])==Decimal(str(packet['focusedHours'][i]))
            assert repair['focusedHours']==(packet['focusedHours'] if packet['status']=='pending' else [0,0])
            if packet['status']=='checked':
                path=ROOT/packet['receipt']
                assert sha256(path.read_bytes()).hexdigest()==packet['receiptSha256']
                receipt=json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt['completeS3R1'] and not receipt['completeGoal']
                fields=['completeD17','completeD19','completeThirdEightMathematicalDispositions']
                for step,field in zip(packet['executionSteps'],fields,strict=True):
                    assert step['status']=='checked' and step['acceptanceField']==field
                    path=ROOT/step['receipt']
                    assert sha256(path.read_bytes()).hexdigest()==step['receiptSha256']
                    receipt=json.loads(path.read_text(encoding='utf8'))
                    assert receipt['passed'] and receipt[field] and not receipt['completeGoal']
        if len(repairs)>=5:
            repair=repairs[4];packet,=repair['rounds']
            assert repair['id']=='S4-entry' and (ROOT/repair['worksheet']).is_file()
            assert packet['id']=='S4-R1' and packet['status']==repair['status']
            assert [p['id'] for p in packet['mathematicalPackages']]==['D25','D29','D31']
            for step in packet['executionSteps']:
                if step['status']=='checked':
                    path=ROOT/step['receipt']
                    assert sha256(path.read_bytes()).hexdigest()==step['receiptSha256']
                    component=json.loads(path.read_text(encoding='utf8'))
                    assert component['passed'] and component[step['acceptanceField']] and not component['completeGoal']
            for i in range(2):
                assert sum(Decimal(str(p['hours'][i])) for p in packet['mathematicalPackages'])==Decimal(str(packet['focusedHours'][i]))
            assert repair['focusedHours']==(packet['focusedHours'] if packet['status']=='pending' else [0,0])
            if packet['status']=='checked':
                path=ROOT/packet['receipt']
                assert sha256(path.read_bytes()).hexdigest()==packet['receiptSha256']
                receipt=json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt['completeS4R1'] and not receipt['completeGoal']
        if len(repairs)>=6:
            repair=repairs[5];packet,=repair['rounds']
            assert repair['id']=='S5-group' and (ROOT/repair['worksheet']).is_file()
            assert packet['id']=='G33' and repair['status']==packet['status']
            assert repair['focusedHours']==(packet['focusedHours'] if packet['status']=='pending' else [0,0])
            if packet['status']=='checked':
                path=ROOT/packet['receipt']
                assert sha256(path.read_bytes()).hexdigest()==packet['receiptSha256']
                receipt=json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt['completeG33'] and not receipt['completeGoal']
        if len(repairs)>=7:
            repair=repairs[6];packet,=repair['rounds']
            assert repair['id']=='R47-controller-completion' and (ROOT/repair['worksheet']).is_file()
            assert packet['id']=='R47-C' and packet['status']==repair['status']
            assert len(packet['statement'])>=160 and len(packet['validation'])>=160
            assert [step['step'] for step in packet['executionSteps']]==[1,2,3]
            assert [part['id'] for part in packet['mathematicalPackages']]==['R47-C1','R47-C2','R47-C3']
            pending_parts = []
            for part in packet['mathematicalPackages']:
                if part['status'] == 'checked':
                    assert not pending_parts and part['hours'] == [0, 0]
                    component_path = ROOT / part['receipt']
                    assert sha256(component_path.read_bytes()).hexdigest() == part['receiptSha256']
                    component = json.loads(component_path.read_text(encoding='utf8'))
                    assert component['passed'] and component[part['acceptanceField']]
                    assert not component['completeChallenge47'] and not component['completeChallenge48']
                    assert not component['completeF07'] and not component['completeGoal']
                else:
                    assert part['status'] == 'pending'
                    pending_parts.append(part['id'])
            for i in range(2):
                assert sum(Decimal(str(part['hours'][i])) for part in packet['mathematicalPackages'])==Decimal(str(packet['focusedHours'][i]))
            assert repair['focusedHours']==(packet['focusedHours'] if packet['status']=='pending' else [0,0])
            boundary=json.loads((ROOT/'docs/benchmarks/padding-domain-boundary-math-proofs.json').read_text(encoding='utf8'))
            assert boundary['passed'] and boundary['completePaddingDomainBoundary']
            assert not boundary['completeChallenge47'] and not boundary['completeChallenge48'] and not boundary['completeF07']
            band=json.loads((ROOT/'docs/benchmarks/padding-band-progress-math-proofs.json').read_text(encoding='utf8'))
            assert band['passed'] and band['completePaddingBandProgress']
            assert not band['acceptedOracleResponseClaimed'] and not band['wholeControllerConvergenceClaimed']
            assert not band['completeChallenge47'] and not band['completeChallenge48'] and not band['completeF07']
            for receipt_path, expected in packet['acceptedDependencyReceiptSha256'].items():
                assert sha256((ROOT/receipt_path).read_bytes()).hexdigest()==expected
                assert json.loads((ROOT/receipt_path).read_text(encoding='utf8'))['passed']
            if packet['status']=='checked':
                path=ROOT/packet['receipt']
                assert sha256(path.read_bytes()).hexdigest()==packet['receiptSha256']
                receipt=json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt['completeR47C'] and not receipt['completeGoal']
            else:
                assert packet['status']=='pending' and not packet.get('receipt')
                ledger=json.loads((ROOT/'docs/benchmarks/challenge-mathematics-1-66.json').read_text(encoding='utf8'))
                assert 47 not in ledger['acceptedChallengeIds'] and 48 not in ledger['acceptedChallengeIds']
    if pending[0] == 'R10.4e.2':
        passes = rows[0]['orderedChallengeReview']
        assert [challenge for item in passes for challenge in item['challenges']] == list(range(1, 67))
        assert [item['id'] for item in passes] == ['D1.'+str(i) for i in range(1, 11)]
        seen_pending=False
        for item in passes:
            assert item['status'] in ['pending','checked'] and len(item['requiredExit']) >= 120
            if item['status']=='checked':
                assert not seen_pending
                path=ROOT/item['receipt']
                assert sha256(path.read_bytes()).hexdigest()==item['receiptSha256']
                receipt=json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt[item['acceptanceField']] and not receipt['completeGoal']
                assert set(item['challenges'])<=set(receipt['acceptedChallengeIds'])
            else:
                deferred = set(contracts.get('executionException', {}).get('deferredChallengeIds', []))
                remaining = set(item['challenges']) - set(item.get('acceptedSubrangeIds', []))
                authorized_deferment = item['id'] == 'D1.6' and {47,48} <= deferred and remaining == {47,48}
                if authorized_deferment:
                    ledger = json.loads((ROOT / 'docs/benchmarks/challenge-mathematics-1-66.json').read_text(encoding='utf8'))
                    assert set(item['acceptedSubrangeIds']) <= set(ledger['acceptedChallengeIds'])
                    assert not deferred.intersection(ledger['acceptedChallengeIds'])
                else:
                    seen_pending=True
                assert not item.get('receipt')
        assert all(not item.get('acceptsByPlanning') for item in passes)
        hotspots = rows[0]['advancedMathematicalChecks']
        assert [item['challenge'] for item in hotspots] == list(range(55, 67))
        for item in hotspots:
            assert len(item['requiredCheck']) >= 140 and item['status'] in ['pending', 'checked']
            if item['status'] == 'checked':
                path = ROOT / item['receipt']
                assert sha256(path.read_bytes()).hexdigest() == item['receiptSha256']
                receipt = json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt[item['acceptanceField']] and not receipt['completeGoal']
                assert item['challenge'] in receipt['acceptedChallengeIds']
            for anchor in item['inputAnchors']:
                assert anchor not in protected and (ROOT / anchor).is_file()
    total = [sum(Decimal(str(row['focusedHours'][i])) for row in rows) for i in range(2)]
    assert total == [Decimal(str(value)) for value in contracts['provisionalFocusedHours']]
    steps = contracts['currentSubsteps']
    assert [step['id'] for step in steps] == ['E4b-online.1', 'E4b-online.2', 'E4b-online.3', 'E4c', 'F']
    assert all(len(step['contract']) >= 80 for step in steps)
    checked_steps, pending_steps = [], []
    for step in steps:
        assert step['status'] in ('checked', 'pending')
        if step['status'] == 'checked':
            assert not pending_steps, 'Skipped an unfinished probability substep'
            from hashlib import sha256
            file = ROOT / step['receipt']
            assert sha256(file.read_bytes()).hexdigest() == step['receiptSha256']
            receipt = json.loads(file.read_text(encoding='utf8'))
            assert receipt['passed'] and receipt[step['acceptanceField']] and not receipt['completeGoal']
            checked_steps.append(step['id'])
        else:
            assert not step.get('receipt')
            pending_steps.append(step['id'])
    # Keep the completed probability worksheet as history after its unit
    # leaves the pending queue; do not compare it with the next unit's price.
    assert contracts['probabilityCompletionTask'] == 'R10.4b.3'
    assert [sum(Decimal(str(step['hours'][i])) for step in steps) for i in range(2)] == [
        Decimal(str(value)) for value in contracts['probabilityCompletionAllowance']]
    assert contracts['buildWaitHours'] is None
    next_probability = pending_steps[0] if pending_steps else None
    assert contracts['firstUncheckedProbabilitySubstep'] == next_probability
    def validate_internal_steps(steps):
        pending_internal = []
        assert len({step['id'] for step in steps}) == len(steps)
        for step in steps:
            assert len(step['action']) >= 60
            components = ([step['checkedComponent']] if step.get('checkedComponent') else []) + step.get('checkedPriceComponents', [])
            for component in components:
                from hashlib import sha256
                file = ROOT / component['receipt']
                assert sha256(file.read_bytes()).hexdigest() == component['sha256']
                evidence = json.loads(file.read_text(encoding='utf8'))
                assert evidence['passed'] and evidence[component['acceptanceField']] and not evidence['completeGoal']
            if step.get('repairProgress'):
                progress = step['repairProgress']
                assert len(progress['nextAction']) >= 100
                assert progress['pending'] and not set(progress['checked']).intersection(progress['pending'])
                assert step.get('checkedComponent')
                component_evidence = json.loads((ROOT / step['checkedComponent']['receipt']).read_text(encoding='utf8'))
                assert all(component_evidence['complete' + package] for package in progress['checked'])
                assert all(not component_evidence['complete' + package] for package in progress['pending'])
            if step['status'] == 'checked':
                assert not pending_internal, 'Skipped unfinished internal substep'
                from hashlib import sha256
                path = ROOT / step['receipt']
                if step.get('receiptSha256'):
                    assert sha256(path.read_bytes()).hexdigest() == step['receiptSha256']
                receipt = json.loads(path.read_text(encoding='utf8'))
                assert receipt['passed'] and receipt[step['acceptanceField']] and not receipt['completeGoal']
            else:
                assert step['status'] == 'pending' and not step.get('receipt')
                pending_internal.append(step['id'])
        return pending_internal

    internal = contracts['currentUnitSubsteps']
    pending_internal = validate_internal_steps(internal)
    assert pending_internal
    assert contracts['currentUnitTask'] == pending[0]
    assert contracts['currentInternalTask'] == pending[0] + '/' + pending_internal[0]
    if pending[0] == 'R10.4d.1' and rows[0].get('requiredMathematicalRepairs'):
        repair, = rows[0]['requiredMathematicalRepairs']
        assert repair['id'] == 'R39-R1' and (ROOT/repair['worksheet']).is_file()
        assert [packet['id'] for packet in repair['rounds']] == ['R39-R1.1','R39-R1.2','R39-R1.3']
        assert [sum(Decimal(str(packet['focusedHours'][i])) for packet in repair['rounds']) for i in range(2)] == list(map(lambda v:Decimal(str(v)),repair['initialFocusedHours']))
        pending_repairs = []
        for packet in repair['rounds']:
            assert len(packet['statement']) >= 100
            if packet['status'] == 'checked':
                assert not pending_repairs, 'Skipped an unfinished computed-controller repair'
                file = ROOT/packet['receipt']
                assert sha256(file.read_bytes()).hexdigest() == packet['receiptSha256']
                proof = json.loads(file.read_text(encoding='utf8'))
                assert proof['passed'] and proof[packet['acceptanceField']] and not proof['completeGoal']
            else:
                assert packet['status'] == 'pending'
                pending_repairs.append(packet)
                procedure = packet['executionSteps']
                assert len(procedure) >= 5
                assert [step['step'] for step in procedure] == list(range(1, len(procedure) + 1))
                assert all(len(step['action']) >= 100 for step in procedure)
                assert len(packet['validation']) >= 100 and packet['plannedEvidence']
                assert not protected.intersection(packet['plannedEvidence'])
        remaining = [sum(Decimal(str(packet['focusedHours'][i])) for packet in pending_repairs) for i in range(2)]
        assert remaining == list(map(lambda v:Decimal(str(v)),repair['focusedHours']))
        assert repair['status'] == ('pending' if pending_repairs else 'checked')
        affine = rows[0].get('affineCompletionRepair')
        extra = [Decimal(0), Decimal(0)]
        if affine:
            assert affine['id'] == 'R39-R2' and (ROOT / affine['worksheet']).is_file()
            assert affine['packets'] == ['R39-R2.1', 'R39-R2.2']
            assert len(affine['statement']) >= 160
            if affine['status'] == 'checked':
                evidence = ROOT / affine['plannedEvidence']
                assert sha256(evidence.read_bytes()).hexdigest() == affine['receiptSha256']
                accepted = json.loads(evidence.read_text(encoding='utf8'))
                assert accepted['passed'] and accepted['completeR39R2'] and not accepted['completeGoal']
                assert affine['focusedHours'] == [0, 0]
            else:
                assert affine['status'] == 'pending'
                assert affine['focusedHours'] == affine['initialFocusedHours']
            extra = [Decimal(str(v)) for v in affine['focusedHours']]
        assert [Decimal(str(rows[0]['baseFocusedHours'][i]))+remaining[i]+extra[i] for i in range(2)] == list(map(lambda v:Decimal(str(v)),rows[0]['focusedHours']))
    if pending[0] == 'R10.4c.2':
        repairs = rows[0]['requiredMathematicalRepairs']
        assert len(repairs) == 1 and repairs[0]['id'] == 'P29-R1'
        repair = repairs[0]
        assert repair['status'] in ('pending','checked')
        assert (ROOT/repair['worksheet']).is_file()
        assert [packet['id'] for packet in repair['rounds']] == ['R1.1','R1.2','R1.3']
        assert all(len(packet['statement']) >= 100 for packet in repair['rounds'])
        assert [sum(Decimal(str(p['focusedHours'][i])) for p in repair['rounds']) for i in range(2)] == [
            Decimal(str(v)) for v in repair['initialFocusedHours']]
        pending_repairs = []
        for packet in repair['rounds']:
            if packet['status'] == 'checked':
                assert not pending_repairs, 'Skipped an unfinished parity repair round'
                from hashlib import sha256
                file = ROOT/packet['receipt']
                assert sha256(file.read_bytes()).hexdigest() == packet['receiptSha256']
                proof = json.loads(file.read_text(encoding='utf8'))
                assert proof['passed'] and proof[packet['acceptanceField']] and not proof['completeGoal']
            else:
                assert packet['status'] == 'pending'
                pending_repairs.append(packet)
                if packet.get('executionSteps'):
                    steps = packet['executionSteps']
                    assert len(steps) >= 4
                    assert [step['step'] for step in steps] == list(range(1, len(steps) + 1))
                    assert all(len(step['action']) >= 100 for step in steps)
                    assert len(packet['validation']) >= 100 and packet['plannedEvidence']
                    assert not protected.intersection(packet['plannedEvidence'])
        assert bool(pending_repairs) == (repair['status'] == 'pending')
        remaining = [sum(Decimal(str(p['focusedHours'][i])) for p in pending_repairs) for i in range(2)]
        assert remaining == list(map(lambda v:Decimal(str(v)),repair['focusedHours']))
        assert [Decimal(str(v)) for v in rows[0]['focusedHours']] == [
            Decimal('0.25')+remaining[0],Decimal('0.75')+remaining[1]]
    if pending[0] == 'R10.4d.2' and rows[0].get('uniformOperandRepair'):
        repair = rows[0]['uniformOperandRepair']
        assert repair['id'] == 'P41-C1' and (ROOT / repair['worksheet']).is_file()
        assert len(repair['statement']) >= 160
        assert repair['packets'] == ['P41-C1.1', 'P41-C1.2', 'P41-C1.3']
        if repair['status'] == 'checked':
            path = ROOT / repair['plannedEvidence']
            assert sha256(path.read_bytes()).hexdigest() == repair['receiptSha256']
            accepted = json.loads(path.read_text(encoding='utf8'))
            assert accepted['passed'] and accepted['completeP41C1'] and not accepted['completeGoal']
            assert repair['focusedHours'] == [0, 0]
        else:
            assert repair['status'] == 'pending' and repair['focusedHours'] == repair['initialFocusedHours']
        extras = rows[0].get('requiredMathematicalRepairs', [])
        for extra in extras:
            assert extra['id'] == 'P41-R' and (ROOT / extra['worksheet']).is_file()
            assert [packet['id'] for packet in extra['rounds']] == ['P41-R1', 'P41-R2', 'P41-R3']
            assert all(len(packet['statement']) >= 160 for packet in extra['rounds'])
            pending_repairs = []
            for packet in extra['rounds']:
                coverage = packet.get('representativeCoverageRepair')
                if coverage:
                    assert coverage['id'] == 'P41-R3.4C'
                    assert coverage['status'] in ('pending', 'checked')
                    assert [step['id'] for step in coverage['steps']] == ['C1', 'C2', 'C3']
                    assert len(coverage['statement']) >= 160 and (ROOT / coverage['worksheet']).is_file()
                    for column in range(2):
                        assert sum(Decimal(str(step['hours'][column])) for step in coverage['steps']) == Decimal(str(coverage['focusedHours'][column]))
                        assert Decimal(str(packet['focusedHours'][column])) == Decimal(str(packet['originalFocusedHours'][column])) + Decimal(str(coverage['focusedHours'][column]))
                    assert not protected.intersection(coverage['plannedEvidence'])
                    if coverage['status'] == 'checked':
                        evidence_path = ROOT / coverage['receipt']
                        assert sha256(evidence_path.read_bytes()).hexdigest() == coverage['receiptSha256']
                        evidence = json.loads(evidence_path.read_text(encoding='utf8'))
                        assert evidence['passed'] and evidence['completeRepresentativeCoverage']
                    else:
                        assert packet['status'] == 'pending'
                packages = packet.get('remainingProducerPackages', [])
                if packages:
                    assert packet['id'] == 'P41-R3'
                    assert [part['id'] for part in packages] == ['P41-R3.S', 'P41-R3.W', 'P41-R3.P', 'P41-R3.A']
                    for column in range(2):
                        assert sum(Decimal(str(part['hours'][column])) for part in packages) == Decimal(str(packet['originalFocusedHours'][column]))
                    for part in packages:
                        assert len(part['exit']) >= 140 and len(part['action']) >= 100
                        assert len(part['validation']) >= 100 and part['evidence']
                        assert not protected.intersection(part['evidence'])
                if packet['status'] == 'checked':
                    assert not pending_repairs, 'Skipped an unfinished historical-recovery proof round'
                    file = ROOT / packet['receipt']
                    assert sha256(file.read_bytes()).hexdigest() == packet['receiptSha256']
                    accepted = json.loads(file.read_text(encoding='utf8'))
                    assert accepted['passed'] and accepted[packet['acceptanceField']] and not accepted['completeGoal']
                else:
                    assert packet['status'] == 'pending'
                    pending_repairs.append(packet)
                    procedure = packet['executionSteps']
                    assert [step['step'] for step in procedure] == [1, 2, 3, 4, 5]
                    assert all(len(step['action']) >= 100 for step in procedure)
                    unfinished_action_seen = False
                    for step in procedure:
                        if step.get('status', 'pending') == 'checked':
                            assert not unfinished_action_seen, 'Skipped an unfinished repair action'
                            component = ROOT / step['receipt']
                            assert sha256(component.read_bytes()).hexdigest() == step['receiptSha256']
                            checked = json.loads(component.read_text(encoding='utf8'))
                            assert checked['passed'] and checked[step['acceptanceField']] and not checked['completeGoal']
                        else:
                            assert step.get('status', 'pending') == 'pending'
                            unfinished_action_seen = True
                    assert unfinished_action_seen, 'Accept the full proof round only through its own gate'
                    assert len(packet['validation']) >= 100 and packet['plannedEvidence']
                    assert not protected.intersection(packet['plannedEvidence'])
            assert extra['status'] == ('pending' if pending_repairs else 'checked')
            for i in range(2):
                assert sum(Decimal(str(p['focusedHours'][i])) for p in extra['rounds']) == Decimal(str(extra['initialFocusedHours'][i]))
                assert sum(Decimal(str(p['focusedHours'][i])) for p in pending_repairs) == Decimal(str(extra['focusedHours'][i]))
        assert [Decimal(str(rows[0]['baseFocusedHours'][i])) + Decimal(str(repair['focusedHours'][i])) +
            sum(Decimal(str(extra['focusedHours'][i])) for extra in extras)
            for i in range(2)] == [Decimal(str(v)) for v in rows[0]['focusedHours']]
    if pending[0] == 'R10.4c.3' and rows[0].get('requiredMathematicalRepairs'):
        repair, = rows[0]['requiredMathematicalRepairs']
        assert repair['id'] == 'P36-R1' and (ROOT/repair['worksheet']).is_file()
        assert [p['id'] for p in repair['rounds']] == ['P36-R1.1', 'P36-R1.2', 'P36-R1.3']
        assert [sum(Decimal(str(p['focusedHours'][i])) for p in repair['rounds']) for i in range(2)] == [
            Decimal(str(v)) for v in repair['initialFocusedHours']]
        pending_repairs = []
        from hashlib import sha256
        for packet in repair['rounds']:
            assert len(packet['statement']) >= 100
            if packet['status'] == 'checked':
                assert not pending_repairs
                file = ROOT/packet['receipt']
                assert sha256(file.read_bytes()).hexdigest() == packet['receiptSha256']
                proof = json.loads(file.read_text(encoding='utf8'))
                assert proof['passed'] and proof[packet['acceptanceField']] and not proof['completeGoal']
            else:
                assert packet['status'] == 'pending'
                pending_repairs.append(packet)
        assert repair['status'] == ('pending' if pending_repairs else 'checked')
        remaining = [sum(Decimal(str(p['focusedHours'][i])) for p in pending_repairs) for i in range(2)]
        assert remaining == [Decimal(str(v)) for v in repair['focusedHours']]
        assert [Decimal(str(v)) for v in rows[0]['focusedHours']] == [
            Decimal(str(rows[0]['baseFocusedHours'][i]))+remaining[i] for i in range(2)]
    if 'R10.4c.1' in contracts['completedUnitWorksheets']:
        group_scope = contracts['completedUnitWorksheets']['R10.4c.1']
        assert [step['id'] for step in group_scope] == ['C1','C2','C3']
        assert not validate_internal_steps(group_scope)
        accepted = json.loads((ROOT/'docs/benchmarks/paper-scope-p25-p27-p31.json').read_text(encoding='utf8'))
        assert accepted['passed'] and accepted['completeR104c1'] and not accepted['completeGoal']
    if 'R10.4c.2' in contracts['completedWorkUnitContracts']:
        curve = contracts['completedWorkUnitContracts']['R10.4c.2']
        assert curve['status'] == 'checked' and curve['acceptanceField'] == 'completeR104c2'
        accepted = json.loads((ROOT/curve['receipt']).read_text(encoding='utf8'))
        assert accepted['passed'] and accepted['completeR104c2'] and not accepted['completeGoal']
        assert accepted['resultBundleCount'] == 26 and accepted['mappedExactEndpointCount'] == 423
        assert not accepted['requiredMathematicalRepairs']
        steps = contracts['completedUnitWorksheets']['R10.4c.2']
        assert [step['id'] for step in steps] == ['O1', 'O2', 'O3']
        assert not validate_internal_steps(steps)
        repair, = curve['requiredMathematicalRepairs']
        assert repair['status'] == 'checked' and repair['focusedHours'] == [0, 0]
        assert [packet['id'] for packet in repair['rounds']] == ['R1.1', 'R1.2', 'R1.3']
        from hashlib import sha256
        for packet in repair['rounds']:
            assert packet['status'] == 'checked'
            file = ROOT/packet['receipt']
            assert sha256(file.read_bytes()).hexdigest() == packet['receiptSha256']
            proof = json.loads(file.read_text(encoding='utf8'))
            assert proof['passed'] and proof[packet['acceptanceField']] and not proof['completeGoal']
    if 'R10.4d.1' in contracts['completedWorkUnitContracts']:
        gcm = contracts['completedWorkUnitContracts']['R10.4d.1']
        assert gcm['status'] == 'checked' and gcm['acceptanceField'] == 'completeR104d1'
        evidence = json.loads((ROOT / gcm['receipt']).read_text(encoding='utf8'))
        assert evidence['passed'] and evidence['completeR104d1'] and not evidence['completeGoal']
        assert evidence['resultBundleCount'] == 21 and evidence['mappedExactEndpointCount'] == 801
        steps = contracts['completedUnitWorksheets']['R10.4d.1']
        assert [step['id'] for step in steps] == ['F1', 'F2', 'F3']
        assert not validate_internal_steps(steps)
        assert 'R10.4d.1' not in pending
    # Preserve the completed MD4 worksheet independently of the current
    # unit, just as the completed probability worksheet is retained above.
    md4 = contracts['completedUnitWorksheets']['R10.4b.4']
    assert [step['id'] for step in md4] == ['W1', 'W2', 'W3', 'W4', 'W5']
    assert not validate_internal_steps(md4)
    accepted_md4 = json.loads((ROOT / 'docs/benchmarks/paper-scope-p19-p20.json').read_text(encoding='utf8'))
    assert accepted_md4['passed'] and accepted_md4['completeR104b4'] and not accepted_md4['completeGoal']
    assert 'R10.4b.4' not in pending
    for step in md4[2:4]:
        assert len(step['repairSteps']) >= 3
        assert all(len(action) >= 60 for action in step['repairSteps'])
    schedule = md4[2]['schedulePackets']
    assert [packet['id'] for packet in schedule] == plan_schedule_ids()
    assert len(schedule) == 5
    worksheet = (ROOT / 'docs/MD4_PAPER_SCOPE_WORK.md').read_text(encoding='utf8')
    pending_schedule = []
    for index, packet in enumerate(schedule):
        if packet['status'] == 'checked':
            assert not pending_schedule, 'Skipped an unfinished MD4 schedule package'
            from hashlib import sha256
            evidence_path = ROOT / packet['receipt']
            assert evidence_path.is_file() and packet['receipt'] in packet['plannedEvidence']
            assert sha256(evidence_path.read_bytes()).hexdigest() == packet['receiptSha256']
            evidence = json.loads(evidence_path.read_text(encoding='utf8'))
            assert evidence['passed'] and evidence[packet['acceptanceField']] and not evidence['completeGoal']
        else:
            assert packet['status'] == 'pending' and not packet.get('receipt')
            pending_schedule.append(packet['id'])
        assert packet['dependsOn'] == ([schedule[index - 1]['id']] if index else ['checked-through-D5'])
        assert packet['id'] in worksheet
        assert len(packet['requiredStatement']) >= 180
        assert len(packet['validation']) >= 100 and len(packet['commitBoundary']) >= 100
        assert packet['inputAnchors'] and len(packet['plannedEvidence']) == 2
        assert not protected.intersection(packet['inputAnchors'] + packet['plannedEvidence'])
        for file in packet['inputAnchors']:
            resolved = (ROOT / file).resolve()
            assert resolved.is_relative_to(ROOT.resolve()) and resolved.is_file()
        for file in packet['plannedEvidence']:
            assert (ROOT / file).resolve().is_relative_to(ROOT.resolve())
    assert pending_schedule == md4[2]['remainingSubtasks']
    assert all(len(contracts['executionPolicy'][key]) >= 60 for key in [
        'scope', 'continuation', 'forecast', 'unknownProofRule', 'finalExit'])
    if next_probability is None:
        completed = json.loads((ROOT / 'docs/benchmarks/paper-scope-p16-p18.json').read_text(encoding='utf8'))
        assert completed['passed'] and completed['completeR104b3']
        assert 'R10.4b.3' not in pending
    return len(rows), len(steps), checked_steps, next_probability


def plan_schedule_ids():
    """Read only the documented pending MD4 schedule, not challenge inventory."""
    worksheet = (ROOT / 'docs/MD4_PAPER_SCOPE_WORK.md').read_text(encoding='utf8')
    section = worksheet.split('### Ordered W3 packages', 1)[1].split('## W4:', 1)[0]
    return re.findall(r'^\| (W3\.[^ |]+) \|', section, re.M)


def check() -> dict:
    plan = (ROOT / 'docs/PURE_MATH_ROUNDS.md').read_text(encoding='utf8')
    papers = (ROOT / 'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
    remaining = int(re.search(r'\*\*(\d+) execution rounds remain', plan).group(1))
    register = plan.split('## Exact remaining execution rounds', 1)[1].split('The paper coverage partition', 1)[0]
    ids = re.findall(r'^\| (R[0-9][^ |]*) \|', register, re.M)
    assert len(ids) == len(set(ids)) == remaining, 'Remaining-round count or duplicate IDs'

    forecast = plan.split('## Forecast, execution intensity and change control', 1)[1].split('| **Total** |', 1)[0]
    assert ids == re.findall(r'^\| (R[0-9][^ |]*) \|', forecast, re.M), 'Forecast order'
    allowances = re.findall(r'^\| R[^ |]* \| ([0-9.]+)–([0-9.]+)(?: plus build)? \|', forecast, re.M)
    assert len(allowances) == remaining, 'Missing per-round allowance'
    totals = [sum(Decimal(row[column]) for row in allowances) for column in range(2)]
    stated = re.search(r'^\| \*\*Total\*\* \| \*\*([0-9.]+)–([0-9.]+) plus build waits\*\*', plan, re.M)
    assert totals == [Decimal(value) for value in stated.groups()], 'Allowance sum'

    input_anchors = set()
    cards = []
    paper_partition = {}
    work_units = []
    for index, round_id in enumerate(ids):
        matches = list(re.finditer(r'^### ' + re.escape(round_id) + r' [^\n]*\n(.*?)(?=^### |^## |\Z)', plan, re.M | re.S))
        assert len(matches) == 1, (round_id, 'Missing or duplicate work card')
        card = matches[0].group(1)
        for field in ['Dependency', 'Input anchors', 'Deliverable', 'Validation', 'Exit check', 'Evidence', 'Next']:
            assert len(re.findall(r'^\*\*' + field + r':\*\* .+', card, re.M)) == 1, (round_id, field)
        for field in ['Resume boundary', 'Commit boundary']:
            assert len(re.findall(r'^\*\*' + field + r':\*\* .+', card, re.M)) == 1, (round_id, field)
        units = re.findall(r'^\| (' + re.escape(round_id) + r'\.[1-9][0-9]*) \| ([^|\n]+) \| ([^|\n]+) \|$', card, re.M)
        unit_count, = re.findall(r'^\*\*Work units:\*\* ([0-9]+)\.', card, re.M)
        assert len(units) == int(unit_count) >= 3, (round_id, 'Work-unit count')
        assert [unit[0] for unit in units] == [round_id + '.' + str(i) for i in range(1, len(units) + 1)], (round_id, 'Work-unit order')
        assert all(len(action.strip()) >= 30 and len(stop.strip()) >= 80 for _, action, stop in units), (round_id, 'Unbounded or underspecified work unit')
        work_units.extend(dict(task=task, round=round_id, action=action.strip(), requiredEvidence=stop.strip()) for task, action, stop in units)
        anchor_line = re.search(r'^\*\*Input anchors:\*\* (.+)', card, re.M).group(1)
        anchors = re.findall(r'`([^`]+)`', anchor_line)
        assert anchors, (round_id, 'No existing input files')
        for file in anchors:
            path = (ROOT / file).resolve()
            assert path.is_relative_to(ROOT.resolve()) and path.is_file(), (round_id, file)
            input_anchors.add(file)
        coverage = re.findall(r'^\*\*Coverage IDs:\*\* (.+)', card, re.M)
        if round_id in ('R10.4a', 'R10.4b', 'R10.4c', 'R10.4d'):
            assert len(coverage) == 1, (round_id, 'Missing exact paper partition')
            paper_partition[round_id] = coverage[0].split()
        else:
            assert not coverage, (round_id, 'Unexpected paper partition')
        cards.append(dict(round=round_id, inputAnchors=anchors,
                          exitCheck=re.search(r'^\*\*Exit check:\*\* (.+)', card, re.M).group(1),
                          paperIds=paper_partition.get(round_id, []), workUnitIds=[unit[0] for unit in units]))
        for step in range(1, 5):
            assert re.search(r'^' + str(step) + r'\. ', card, re.M), (round_id, step)
        if index + 1 < remaining:
            assert '**Next:** ' + ids[index + 1] + '.' in card, (round_id, 'Next order')

    # Closed paper rounds retain their original cards in history and their
    # exact ID partitions in checked manifests. Remaining cards alone are
    # not the complete paper inventory.
    paper_rounds = ['R10.4a', 'R10.4b', 'R10.4c', 'R10.4d']
    manifest_by_round = {'R10.4a': 'paper-scope-p1-p15.json', 'R10.4b': 'paper-scope-p16-p24.json',
        'R10.4c':'paper-scope-p25-p36.json','R10.4d':'paper-scope-p37-p41.json'}
    acceptance_by_round = {'R10.4a': 'completeR104a', 'R10.4b': 'completeR104b','R10.4c':'completeR104c','R10.4d':'completeR104d'}
    for round_id in paper_rounds:
        if round_id not in ids:
            assert round_id in manifest_by_round, ('Missing closed paper receipt', round_id)
            receipt = json.loads((ROOT / 'docs/benchmarks' / manifest_by_round[round_id]).read_text(encoding='utf8'))
            assert receipt['passed'] and receipt[acceptance_by_round[round_id]] and not receipt['completeGoal']
            assert all(row['mathematicalScopeAccepted'] for row in receipt['rows'])
            paper_partition[round_id] = receipt['paperIds']
    paper_partition = {round_id: paper_partition[round_id] for round_id in paper_rounds}
    paper_ids = re.findall(r'^### (P\d+a?) ', papers, re.M)
    arithmetic_open = 'R10.1' in ids
    history = (ROOT / 'docs/PURE_MATH_ROUNDS_HISTORY.md').read_text(encoding='utf8')
    arithmetic_plan = plan if arithmetic_open else history
    batches = arithmetic_plan.split('#### R10.1 implementation batches and exact stopping points', 1)[1].split('### R10.2', 1)[0]
    batch_table = batches.split('#### R10.1 E-F: ordered remaining proof tasks', 1)[0]
    assert re.findall(r'^\| ([A-F]) \|', batch_table, re.M) == list('ABCDEF'), 'R10.1 ordered batches'
    required = {'P' + str(index) for index in range(1, 42)} | {'P30a', 'P40a'}
    assert len(paper_ids) == len(set(paper_ids)) == 43 and set(paper_ids) == required, 'Paper inventory'
    assert '**15 + 9 + 13 + 6 = 43**' in plan, 'Paper partition'
    partition_ids = [item for group in paper_partition.values() for item in group]
    assert len(partition_ids) == len(set(partition_ids)) == 43
    assert set(partition_ids) == required, 'Paper partition coverage'
    assert list(map(len, paper_partition.values())) == [15, 9, 13, 6]
    expected_partition = {
        'R10.4a': {'P' + str(i) for i in range(1, 16)},
        'R10.4b': {'P' + str(i) for i in range(16, 25)},
        'R10.4c': {'P' + str(i) for i in range(25, 37)} | {'P30a'},
        'R10.4d': {'P' + str(i) for i in range(37, 42)} | {'P40a'},
    }
    assert {key: set(value) for key, value in paper_partition.items()} == expected_partition
    result_worklists = plan.split('## Result worklists for the four paper rounds', 1)[1].split('## R11 ', 1)[0]
    result_rows = []
    for round_id, required_ids in paper_partition.items():
        section = result_worklists.split('#### ' + round_id + ' result worklist', 1)[1].split('#### ', 1)[0]
        rows = re.findall(r'^\| (P\d+a?) \| ([^|\n]+) \| ([^|\n]+) \|$', section, re.M)
        assert [row[0] for row in rows] == required_ids, (round_id, 'Result worklist order/coverage')
        assert all(len(claim.strip()) >= 30 and len(boundary.strip()) >= 30 for _, claim, boundary in rows)
        result_rows.extend(rows)
    assert len(result_rows) == 43
    # Keep the stable work cards while distinguishing checked work inside an
    # open round. A component checkpoint does not retire its parent round.
    closed_work_units = []
    for closed_round, count in [('R10.4b',6),('R10.4c',4),('R10.4d',3)]:
        if closed_round not in ids:
            closed_card, = re.findall(r'^### '+re.escape(closed_round)+r' [^\n]*\n(.*?)(?=^### |^## |\Z)', plan, re.M | re.S)
            closed_units = re.findall(r'^\| ('+re.escape(closed_round)+r'\.[1-9][0-9]*) \| ([^|\n]+) \| ([^|\n]+) \|$', closed_card, re.M)
            assert [row[0] for row in closed_units] == [closed_round+'.'+str(i) for i in range(1,count+1)]
            closed_work_units.extend(dict(task=task,round=closed_round,action=action.strip(),requiredEvidence=evidence.strip())
                for task,action,evidence in closed_units)
    work_units = closed_work_units + work_units
    status_path = ROOT / 'docs/benchmarks/pure-math-work-unit-status.json'
    status = json.loads(status_path.read_text(encoding='utf8'))
    assert status['scope'] == 'pure-mathematics'
    assert status['roundIds'] == ids
    assert [row['task'] for row in status['workUnits']] == [row['task'] for row in work_units]
    checked, pending, seen_pending = [], [], False
    for row in status['workUnits']:
        assert row['status'] in ('checked', 'pending'), row['task']
        if row['status'] == 'checked':
            assert not seen_pending, ('Skipped unfinished work unit', row['task'])
            receipt_path = (ROOT / row['receipt']).resolve()
            assert receipt_path.is_relative_to(ROOT.resolve()) and receipt_path.is_file()
            receipt = json.loads(receipt_path.read_text(encoding='utf8'))
            assert receipt['passed'] and receipt[row['acceptanceField']]
            assert not receipt['completeGoal']
            checked.append(row['task'])
        else:
            seen_pending = True
            assert not row.get('receipt') and not row.get('acceptanceField')
            pending.append(row['task'])
    assert pending and status['nextTask'] == pending[0]
    assert status['registeredWorkUnits'] == len(work_units)
    assert status['checkedWorkUnits'] == len(checked)
    assert status['remainingWorkUnits'] == len(pending)
    assert f'**{len(pending)} unchecked work units remain' in plan
    assert f'Next task: **{pending[0]}**' in plan
    for unit, row in zip(work_units, status['workUnits'], strict=True):
        unit['status'] = row['status']
        if row['status'] == 'checked':
            unit['receipt'] = row['receipt']
            unit['acceptanceField'] = row['acceptanceField']
    tasks = batches.split('#### R10.1 E-F: ordered remaining proof tasks', 1)[1]
    task_ids = re.findall(r'^\| (E[1-4]|F) \|', tasks, re.M)
    assert task_ids == ['E1', 'E2', 'E3', 'E4', 'F'], 'Current bottleneck work order'
    task_allowances = re.findall(r'^\| (?:E[3-4]|F) \|.*?\| ([0-9.]+)–([0-9.]+) \|$', tasks, re.M)
    assert len(task_allowances) == 3
    task_totals = [sum(Decimal(row[column]) for row in task_allowances) for column in range(2)]
    if arithmetic_open:
        assert task_totals == [Decimal(value) for value in allowances[ids.index('R10.1')]]
    else:
        assert '## Closed R10.1' in plan
        model = json.loads((ROOT / 'docs/benchmarks/curve-arithmetic-model-source-checkpoint.json').read_text(encoding='utf8'))
        assert model['passed'] and model['completeR101'] and not model['completeGoal']
        if ids[0] != 'R10.2':
            assert '## Closed R10.2' in plan
            classical = json.loads((ROOT / 'docs/benchmarks/schoof-complexity-source-checkpoint.json').read_text(encoding='utf8'))
            assert classical['passed'] and classical['completeR102'] and not classical['completeGoal']
            if ids[0] != 'R10.3':
                assert '## Closed R10.3' in plan
                sea = json.loads((ROOT / 'docs/benchmarks/sea-complexity-source-checkpoint.json').read_text(encoding='utf8'))
                assert sea['passed'] and sea['completeR103'] and not sea['completeGoal']
    assert '**exactly 66 unique rows, numbered 1-66**' in plan, 'Challenge crosswalk'
    stated_units, stated_pending, stated_rounds = map(int, re.search(
        r'\*\*(\d+) registered work units in this schedule; (\d+) are unchecked across (\d+) remaining acceptance rounds\*\*', plan).groups())
    assert len(work_units) == len({unit['task'] for unit in work_units}) == stated_units
    assert stated_rounds == remaining
    assert stated_pending == len(pending)
    repairs = ['R10.4a1', 'R10.4a2']
    remaining_repairs = [round_id for round_id in repairs if round_id in ids]
    if 'R10.4a' in ids:
        assert ids[:len(remaining_repairs) + 1] == remaining_repairs + ['R10.4a'], 'P15 repair dependency order'
    else:
        assert not remaining_repairs, 'Closed paper audit has an unfinished required repair'
    for round_id, required_terms in [
        ('R10.4a1', ['cache invariant', 'overlapping', 'lossless', 'oldest tie']),
        ('R10.4a2', ['ninth-tied-candidate', 'certificate', 'final uniqueness', 'first-eight']),
    ]:
        context = plan if round_id in ids else history
        card = re.search(r'^### ' + round_id + r' [^\n]*\n(.*?)(?=^### |^## |\Z)', context, re.M | re.S).group(1)
        assert all(term in card for term in required_terms), (round_id, 'Missing repair contract')
    if 'R10.4a1' not in ids:
        codec = json.loads((ROOT / 'docs/benchmarks/lzss-program-source-checkpoint.json').read_text(encoding='utf8'))
        assert codec['passed'] and codec['completeR104a1'] and not codec['completeGoal']
    if 'R10.4a2' not in ids:
        beam = json.loads((ROOT / 'docs/benchmarks/compression-beam-source-checkpoint.json').read_text(encoding='utf8'))
        assert beam['passed'] and beam['completeR104a2'] and not beam['completeGoal']
        assert beam['suffixStages'] == 44 and beam['alignmentConditions'] == 2860
        assert beam['everyPrefixAndBothChannelsRecover']
        assert not beam['remainingScoreOrSurvivalPremise']
    for name in ['PURE_MATH_ROUNDS', 'PURE_MATH_NEXT', 'SCHOOF_ODD_SELECTOR_WORK',
                 'SCHOOF_SELECTORS_WORK', 'CURVE_GENERATED_ENTRY_WORK',
                 'CURVE_ORIGINAL_ENTRIES_WORK', 'CURVE_AUXILIARY_PARAMETERS_WORK',
                 'CURVE_AUXILIARY_SUBSTITUTION_WORK', 'CURVE_GENERATOR_INPUT_BOUNDS_WORK',
                 'CURVE_AUXILIARY_SHARP_WORK',
                 'CURVE_ROOT_INPUT_PRICES_WORK', 'CURVE_KERNEL_INPUT_PRICES_WORK',
                 'CURVE_REGULAR_TARGET_PRICES_WORK', 'CURVE_PREPARED_INPUT_PRICES_WORK',
                 'CURVE_QUOTIENT_IMAGE_PRICES_WORK', 'CURVE_RETRY_SPLIT_PRICES_WORK',
                 'CURVE_ELKIES_RETRY_INPUT_PRICES_WORK',
                 'CURVE_CHECKED_ATTEMPT_INPUT_PRICES_WORK', 'CURVE_ATKIN_SCAN_INPUT_PRICES_WORK',
                 'CURVE_ATKIN_PARENT_INPUT_PRICES_WORK', 'CURVE_RESIDUE_INPUT_BOUNDS_WORK',
                 'CURVE_STATE_INPUT_BOUNDS_WORK',
                 'CURVE_COUNTER_FINITE_BUDGETS_WORK',
                 'CURVE_COUNTER_PARAMETERS_WORK',
                 'PURE_MATH_ROUNDS_HISTORY']:
        path = ROOT / 'docs' / (name + '.md')
        for link in re.findall(r'\]\(([^)]+)\)', path.read_text(encoding='utf8')):
            if not re.match(r'https?://', link) and not link.startswith('#'):
                assert (path.parent / link.split('#')[0]).exists(), (name, link)

    for card in cards:
        card['registeredWorkUnitIds'] = card['workUnitIds']
        card['workUnitIds'] = [task for task in card['workUnitIds'] if task in pending]
    contract_units, probability_substeps, checked_steps, next_substep = check_execution_contracts(ids, pending, allowances)
    contracts = json.loads((ROOT / 'docs/benchmarks/pure-math-execution-contracts.json').read_text(encoding='utf8'))
    proof_rounds = [packet for row in contracts['workUnits'] for repair in row.get('requiredMathematicalRepairs', [])
        for packet in repair['rounds'] if packet['status'] == 'pending']
    return dict(passed=True, remainingExecutionRounds=remaining,
                remainingInternalProofRounds=[packet['id'] for packet in proof_rounds],
                additionalDetailedRepairActions=sum(
                    step.get('status', 'pending') != 'checked'
                    for packet in proof_rounds for step in packet.get('executionSteps', [])),
                detailedWorkCards=len(ids), orderedStepsAndNextMatch=True,
                paperInventoryIds=len(paper_ids), focusedHours=list(map(float, totals)),
                inputAnchorFiles=len(input_anchors), explicitExitChecks=len(cards),
                currentArithmeticImplementationBatches=6 if arithmetic_open else 0,
                currentArithmeticOrderedTasks=task_ids if arithmetic_open else [],
                remainingArithmeticOrderedTasks=['E3', 'E4', 'F'] if arithmetic_open else [],
                closedR101=not arithmetic_open,
                closedR102='R10.2' not in ids,
                closedR103='R10.3' not in ids,
                requiredP15RepairRounds=repairs,
                remainingP15RepairRounds=remaining_repairs,
                closedR104a1='R10.4a1' not in ids,
                closedR104a2='R10.4a2' not in ids,
                closedR104a='R10.4a' not in ids,
                exactPaperPartition=paper_partition, paperResultWorklistRows=len(result_rows),
                requiredChallengeCrosswalk=list(range(1, 67)),
                roundContracts=cards,
                orderedWorkUnits=work_units, registeredExecutionWorkUnits=len(work_units),
                checkedWithinOpenRounds=checked, remainingExecutionWorkUnits=len(pending),
                pendingWorkUnitIds=pending, nextExecutionTask=pending[0],
                executionContractWorkUnits=contract_units,
                completionCampaignRounds=remaining,
                preciseFinishTargets=contract_units,
                currentProbabilitySubsteps=probability_substeps,
                checkedProbabilitySubsteps=checked_steps,
                firstUncheckedProbabilitySubstep=next_substep,
                localLinksValid=True,
                scope='Plan structure, inventory and arithmetic; no mathematical round or paper proof is certified by this check.')


if __name__ == '__main__':
    print(json.dumps(check(), indent=2))

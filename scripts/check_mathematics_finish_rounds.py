"""Check finish-round coverage, dependencies and accepted evidence; no native imports."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
from decimal import Decimal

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
    assert accepted['passed'] and data['acceptedOrderedChallengeIds'] == accepted.get('acceptedContiguousChallengeIds', accepted['acceptedChallengeIds'])
    if 'acceptedChallengeIds' in data:
        assert data['acceptedChallengeIds'] == accepted['acceptedChallengeIds']
        deferred = data['deferredChallengeIds']
        assert deferred == accepted['deferredChallengeIds']
        assert deferred == []
        def is_deferred(row):
            remaining = set(row['challenges']) - set(accepted['acceptedChallengeIds'])
            return bool(remaining) and remaining <= set(deferred)
        assert data['activeNextRound'] == next(r['id'] for r in data['rounds']
            if r['status'] == 'pending' and not is_deferred(r))
    assert data['acceptedOrderedChallengeIds'] == list(range(1, len(data['acceptedOrderedChallengeIds']) + 1))
    rows = data['rounds']
    assert [r['id'] for r in rows] == [f'F{i:02}' for i in range(29)]
    pending = [r for r in rows if r['status'] == 'pending']
    assert data['nextRound'] == pending[0]['id'] and data['remainingExecutionRounds'] == len(pending)
    assert [r['executionOrdinal'] for r in pending] == list(range(1, len(pending) + 1))
    assert all(len(r['executionSummary']) >= 70 and len(r['estimateClass']) >= 15 for r in pending)
    policy = data['executionPolicy']
    assert set(policy) == {'roundMeaning', 'economy', 'resumeContract'}
    assert all(len(value) >= 200 for value in policy.values())
    risks = data['mathematicalRouteRisks']
    assert [(r['id'], r['round']) for r in risks] == [
        ('MR47', 'F07'), ('MR61', 'F16'), ('MR62', 'F17'), ('MR66', 'F21')]
    assert len(data['routeRiskRule']) >= 200
    for risk in risks:
        assert risk['round'] in {r['id'] for r in pending}
        assert risk['status'] in ['open', 'audit required']
        assert all(len(risk[field]) >= 120 for field in ['requirement', 'nextInvestigation', 'exit', 'forecast'])
    assert [value for batch in data['executionBatches'] for value in batch['rounds']] == [r['id'] for r in pending]
    totals = [sum(Decimal(str(r['planningFocusedHours'][i])) for r in pending) for i in range(2)]
    assert totals == list(map(lambda v: Decimal(str(v)), data['provisionalFocusedHours']))
    assert data['provisionalFocusedHours'] == contracts['provisionalFocusedHours']
    papers = json.loads((ROOT / 'docs/benchmarks/paper-scope-all-43.json').read_text(encoding='utf8'))
    paper_names = set(papers['theoremNames'])
    assert len(data['roundStartRunbook']) >= 5 and len(data['progressReportContract']) >= 100
    pending_obligations = []
    for gate in contracts['roundOrder']:
        units = {u['task'] for u in contracts['workUnits'] if u['round'] == gate}
        selected = [r for r in pending if set(r['ownerUnits']) <= units]
        for i in range(2):
            assert sum(Decimal(str(r['planningFocusedHours'][i])) for r in selected) == sum(
                Decimal(str(u['focusedHours'][i])) for u in contracts['workUnits'] if u['task'] in units)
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
            lower, upper = row['planningFocusedHours']
            assert 0 < lower <= upper
            assert len(row['reviewRisk']) >= 80 and len(row['buildBoundary']) >= 80
            assert row['checkpointIds'] == [row['id'] + '.' + str(i) for i in range(1, len(row['actions']) + 1)]
            packet = row['executionPacket']
            assert len(packet['workKind']) >= 10 and len(packet['domain']) >= 80
            assert len(packet['firstAction']) >= 80 and len(packet['principalFalseClosure']) >= 80
            assert len(packet['acceptance']) >= 100
            obligations = packet['obligations']
            assert len(obligations) >= 3
            assert [item['id'] for item in obligations] == [row['id'] + '-T' + str(i) for i in range(1, len(obligations) + 1)]
            for item in obligations:
                assert len(item['statement']) >= 100
                if item['status'] == 'pending':
                    assert not item.get('acceptedEvidence')
                    pending_obligations.append(item['id'])
                else:
                    assert item['status'] == 'checked' and item['acceptedEvidence']
                    for evidence in item['acceptedEvidence']:
                        path = ROOT / evidence['receipt']
                        assert evidence['receipt'] not in protected
                        assert sha256(path.read_bytes()).hexdigest() == evidence['receiptSha256']
                        component = json.loads(path.read_text(encoding='utf8'))
                        assert component['passed'] and component[evidence['acceptanceField']]
                        assert not component.get('completeGoal', False)
                        assert evidence['theoremNames'] and set(evidence['theoremNames']) <= set(component['theoremNames'])
                        if evidence['acceptanceField'] == 'completeF19T4':
                            assert row['id'] == 'F19' and component['pureMathematicsOnly']
                            assert not component['completeF19']
                            assert set(component['theoremNames']) == set(evidence['theoremNames'])
                            checked_names = set()
                            components = component['componentReceiptsSha256']
                            assert len(components) == 4
                            for source_path, source_hash in components.items():
                                source_bytes = (ROOT / source_path).read_bytes()
                                assert sha256(source_bytes).hexdigest() == source_hash
                                source_receipt = json.loads(source_bytes)
                                assert source_receipt['passed'] and source_receipt['pureMathematicsOnly']
                                checked_names.update(source_receipt['theoremNames'])
                                axioms = source_receipt['axiomDependencies']
                                if isinstance(axioms, dict):
                                    axioms = [item for values in axioms.values() for item in values]
                                assert set(axioms) <= {'propext', 'Classical.choice', 'Quot.sound'}
                            assert set(component['theoremNames']) <= checked_names
                            assert set(component['axiomDependencies']) <= {
                                'propext', 'Classical.choice', 'Quot.sound'}
                            report = (ROOT / 'docs/GCM64_SOURCE_CORRESPONDENCE.md').read_text(encoding='utf8')
                            assert sha256(report.replace('\r\n', '\n').encode('utf8')).hexdigest() == \
                                component['sourceCorrespondenceSha256Lf']
                            for source_path, source_hash in component['hostSourceSha256Lf'].items():
                                source = (ROOT / source_path).read_text(encoding='utf8')
                                assert sha256(source.replace('\r\n', '\n').encode('utf8')).hexdigest() == source_hash
                            execution = component['hostExecution']
                            assert execution['python']['exitCode'] == 0
                            assert execution['csharp']['exitCode'] == 0
                            assert execution['rounds'] <= 127
                            assert execution['oracleQueries'] <= 16646018
                            assert execution['changedPacketAccepted']
                        if evidence['acceptanceField'] in {'completeF17T1', 'completeF17T2', 'completeF18T1'}:
                            expected_round = 'F17' if evidence['acceptanceField'].startswith('completeF17') else 'F18'
                            assert row['id'] == expected_round and not component['complete' + expected_round]
                            assert component['pureMathematicsOnly']
                            assert set(component['theoremNames']) == set(evidence['theoremNames'])
                            for source_path, source_hash in component['sourceSha256Lf'].items():
                                source = (ROOT / source_path).read_text(encoding='utf8')
                                assert sha256(source.replace('\r\n', '\n').encode('utf8')).hexdigest() == source_hash
                        if evidence['acceptanceField'] in {
                            'completeF16T1Mathematics',
                            'completeF19T1Mathematics',
                            'completeF20T1Mathematics',
                            'completeF20T2Mathematics',
                        }:
                            expected_round = evidence['acceptanceField'][8:11]
                            assert row['id'] == expected_round and not component['complete' + expected_round]
                            assert len(component['componentReceipts']) == {'F16': 3, 'F19': 2, 'F20': 1}[expected_round]
                            for source_path, source_hash in component['componentReceipts'].items():
                                source_bytes = (ROOT / source_path).read_bytes()
                                assert sha256(source_bytes).hexdigest() == source_hash
                                source_receipt = json.loads(source_bytes)
                                assert source_receipt['passed'] and source_receipt['pureMathematicsOnly']
                                legacy_hashes = source_receipt.get('sourceSha256Lf', {})
                                for legacy_path, legacy_hash in legacy_hashes.items():
                                    source = (ROOT / legacy_path).read_text(encoding='utf8')
                                    assert sha256(source.replace('\r\n', '\n').encode('utf8')).hexdigest() == legacy_hash
                                modules = (source_receipt.get('freshCheckedModules') or
                                           source_receipt.get('checkedModules') or
                                           source_receipt.get('modules'))
                                assert modules or legacy_hashes
                                if modules:
                                    for name, hashes in modules.items():
                                        source = (ROOT / 'lean' / (name + '.lean')).read_text(encoding='utf8')
                                        assert sha256(source.replace('\r\n', '\n').encode('utf8')).hexdigest() == hashes['sourceSha256Lf']
            assert set(packet['reusePaperIds']) <= set(papers['paperIds'])
            selected = [b for b in papers['resultBundles'] if b['paperId'] in packet['reusePaperIds']]
            assert packet['reuseResultBundleIds'] == [b['id'] for b in selected]
            assert set(packet['exactReuseAnchorNames']) <= paper_names
            assert set(packet['exactReuseAnchorNames']) <= {name for b in selected for name in b['theoremNames']}
        for partial in row.get('checkedPartialEvidence', []):
            assert row['status'] == 'pending' and not partial['completeParent']
            path = ROOT / partial['receipt']
            assert sha256(path.read_bytes()).hexdigest() == partial['receiptSha256']
            component = json.loads(path.read_text(encoding='utf8'))
            assert component['passed'] and component[partial['acceptanceField']]
            assert component['checkedExactNames'] == partial['checkedExactNames']
            if partial['acceptanceField'] == 'completeTwistFoundations60':
                assert row['id'] == 'F15'
                assert component['completeF15R1'] and component['completeF15R2']
                assert component['computedOriginalCounterAndTwistCount'] and component['manualTrialProgramCertified']
                assert component['sourceExactOrdersProved'] and component['manualCoordinateSourceSelection']
                assert component['manualObservedUnsignedScansProved'] and component['publicZeroAndBothLiftCompletionProved']
                assert component['separateParityTagClassifierProved'] and component['scanAndParityUnionAllocationProved']
                assert not component['acceptsChallenge60'] and not component['completeF15MathematicalDispositions']
                assert not component['actualWholeClientBadEventJoined'] and not component['fullFailureProbabilityClaimed']
                assert not component['nativeCodeChanged'] and not component['nativeCodeExecuted']
                assert not component['completeMathematics'] and not component['completeGoal']
                continue
            if partial['acceptanceField'] == 'completeOriginalCounterCompletion59':
                assert row['id'] == 'F14'
                assert component['originalAdmissionSuccessPremiseRemoved']
                assert component['originalAndFallbackWorkCharged'] and component['wholeCounterFailureEventEmpty']
                assert component['allFiniteSamplerTranscriptsIncluded'] and component['primeFieldDomainExplicit']
                assert component['nativeAdapterRequired']
                assert not component['nativeCodeChanged'] and not component['nativeCodeExecuted']
                assert not component['completeF14MathematicalDispositions'] and not component['completeR104e2']
                assert not component['completeMathematics'] and not component['completeGoal']
                continue
            if partial['acceptanceField'] in {
                'completeGeneralLllRowFactorSlack', 'completeGeneralLllRowFactorSharpness',
                'completeGeneralLllSourceQuality',
            }:
                assert row['id'] == 'F17' and component['pureMathematicsOnly']
                assert not component['acceptsChallenge62'] and not component['completeF17']
                assert not component['fullFailureProbabilityClaimed']
                assert not component['nativeCodeChanged'] and not component['nativeCodeExecuted']
                continue
            if partial['acceptanceField'] in {
                'completeF19OptimizedPackedModel', 'completeF20ByteObservationModel',
            }:
                expected_round = ('F19' if partial['acceptanceField'] ==
                                  'completeF19OptimizedPackedModel' else 'F20')
                assert row['id'] == expected_round and component['pureMathematicsOnly']
                assert not component['complete' + expected_round + 'T4']
                assert not component['complete' + expected_round]
                assert not component['completeGoal'] and component['leanMemoryLimitMiB'] <= 2048
                assert len(component['sourceSha256Lf']) == component['localDependencyClosureCount']
                assert len(component['freshObjectSha256']) == component['directCompiledModuleCount']
                assert component['cachedLocalModuleCount'] + component['directCompiledModuleCount'] == component['localDependencyClosureCount']
                assert set(component['theoremNames']) == set(component['axiomDependencies'])
                standard = {'propext', 'Classical.choice', 'Quot.sound'}
                assert all(set(names) <= standard for names in component['axiomDependencies'].values())
                for module, expected in component['sourceSha256Lf'].items():
                    source = (ROOT / 'lean' / (module + '.lean')).read_text(encoding='utf8')
                    assert sha256(source.replace('\r\n', '\n').encode('utf8')).hexdigest() == expected
                continue
            if partial['acceptanceField'] in {'sourceWorkLowerBound', 'explicitMilestoneWindow'}:
                assert row['id'] == 'F07' and component['pureMathematicsOnly']
                assert not partial['completeParent']
                assert 'controller' in ' '.join(component['limits'])
                continue
            if partial['acceptanceField'] == 'completePaddingSearchPrimitives':
                assert not component['completeR47C1']
            elif partial['acceptanceField'] == 'acceptedPartialC2MathematicsOnly':
                assert component['completeR47C1'] and not component['completeR47C2']
                assert component['exactUniformQuerySeparationCount']
                assert component['exactAllRivalUniformSource129BitCountBound']
                assert component['exactSamplerExhaustion129BitCountBound']
                assert not component['wholeAlgorithm128BitFailureBoundProved']
                assert not component['operationalFallbackImplementedOrCertified']
            elif partial['acceptanceField'] == 'acceptedPartialSamplerMathematicsOnly':
                assert component['completeManualBoundedSampler']
                assert component['exactSingleRequestUniformCountLaw']
                assert component['exactSingleRequestExhaustionCount'] and component['exactConsumedWordBound']
                assert not component['independentMultiRequestLawProved']
                assert not component['stoppedSharedStreamLawJoined'] and not component['completeR47C2Sampler']
                assert not component['completeR47C2'] and not component['wholeAlgorithm128BitFailureBoundProved']
            elif partial['acceptanceField'] == 'acceptedJointSamplerMathematicsOnly':
                assert component['completeR47C2Sampler'] and component['exactJointConditionalUniformLaw']
                assert component['finiteSingleStreamLayoutProved'] and component['independentMultiRequestLawProved']
                assert component['wholeUniformSourceSeparation128BitRationalBound']
                assert component['binaryWordSpaceBoundsDischarged'] and component['sourceDerivedUniqueCompatibilityProved']
                assert not component['variableConsumedOffsetSamplerCertified']
                assert not component['completeR47C2'] and not component['efficientControllerReadoutProved']
                assert not component['wholeAlgorithm128BitFailureBoundProved']
            else:
                assert partial['acceptanceField'] == 'completeR47C1' and component['completeR47C1']
                assert not component['completeR47C2'] and not component['completeR47C3']
            assert not component['completeChallenge47']
            assert not component['completeChallenge48'] and not component['completeF07']
            assert not component['completeGoal']
        if row.get('acceptedSubrangeIds'):
            component_ids=set()
            for receipt_path, expected in row['acceptedSubcomponentReceiptSha256'].items():
                assert receipt_path not in protected and sha256((ROOT/receipt_path).read_bytes()).hexdigest()==expected
                component=json.loads((ROOT/receipt_path).read_text(encoding='utf8'))
                assert component['passed'] and not component['completeGoal']
                component_ids.update(component['acceptedChallengeIds'])
            assert set(row['acceptedSubrangeIds'])==component_ids
            assert component_ids<=set(data['acceptedOrderedChallengeIds'])
        if row.get('remainingC2Tasks'):
            tasks = row['remainingC2Tasks']
            assert [task['id'] for task in tasks] == ['R47-C2-SOURCE', 'R47-C2-SAMPLER', 'R47-C2-JOIN']
            assert [task['status'] for task in tasks] == ['pending', 'checked', 'pending']
            assert all(len(task['statement']) >= 160 for task in tasks)
            assert not tasks[0].get('acceptedEvidence') and not tasks[2].get('acceptedEvidence')
            sampler_evidence, = tasks[1]['acceptedEvidence']
            sampler_path = ROOT / sampler_evidence['receipt']
            assert sha256(sampler_path.read_bytes()).hexdigest() == sampler_evidence['receiptSha256']
            sampler = json.loads(sampler_path.read_text(encoding='utf8'))
            assert sampler['passed'] and sampler[sampler_evidence['acceptanceField']]
            assert sampler_evidence['theoremNames'] and set(sampler_evidence['theoremNames']) <= set(sampler['theoremNames'])
            assert not sampler['wholeAlgorithm128BitFailureBoundProved'] and not sampler['completeChallenge47']
            repair = next(item for item in contracts['workUnits'][0]['requiredMathematicalRepairs']
                          if item['id'] == 'R47-controller-completion')
            assert repair['rounds'][0]['mathematicalPackages'][1]['remainingMathematicalTasks'] == tasks
            steps = row['internalWorkOrder']
            assert [step['order'] for step in steps] == [1, 2, 3, 4]
            assert [step['id'] for step in steps] == [task['id'] for task in tasks] + ['R47-C3']
            assert all(len(step['deliverable']) >= 130 and len(step['exit']) >= 100 for step in steps)
            pinned = repair['rounds'][0]['mathematicalPackages'][1]['acceptedSamplerPartialCheckpoint']
            assert pinned['receipt'] in data['reusedEvidenceSha256']
            assert data['reusedEvidenceSha256'][pinned['receipt']] == pinned['receiptSha256']
            assert pinned['acceptanceField'] == 'acceptedPartialSamplerMathematicsOnly'
            assert not pinned['wholeSamplerAccepted'] and not pinned['wholeC2Accepted']
            joined = repair['rounds'][0]['mathematicalPackages'][1]['acceptedJointSamplerCheckpoint']
            assert joined['receipt'] == sampler_evidence['receipt']
            assert joined['receiptSha256'] == sampler_evidence['receiptSha256']
            assert joined['wholeSamplerAccepted'] and not joined['wholeC2Accepted']
        known.add(row['id'])
    assert owners == set(data['parentPendingUnits'])
    assert len(pending_obligations) == len(set(pending_obligations))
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
                pendingTheoremOrReleaseObligations=len(pending_obligations),
                nextRound=data['nextRound'], planningIsNotProofAcceptance=True)


if __name__ == '__main__':
    print(json.dumps(check()))

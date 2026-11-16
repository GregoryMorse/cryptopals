"""Accept the complete P41-R3 mathematical work; never execute native code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'p41-producer-source/'
TARGET = 'docs/benchmarks/p41-recovery-budget-math-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE + 'p41-producer-audit-plan.json')
assert plan['scopeContract']['id'] == 'P41-R3'
modules = plan['modules'] + [plan['auditModule']]
assert len(plan['modules']) == len(set(plan['modules'])) == 13
assert len(plan['newTheoremNames']) == len(set(plan['newTheoremNames'])) == 142
prior = read('docs/benchmarks/p41-signed-reliability-events-proofs.json')
assert prior['passed'] and prior['completeP41R3Probability']
assert plan['reusedProbabilityNames'] == prior['theoremNames']
assert plan['theoremNames'] == prior['theoremNames'] + plan['newTheoremNames']
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 193
verify(plan['sourceSha256'])
known = {}
for path in plan['baselineReceipts']:
    accepted = read(path)
    assert accepted['passed']
    for source, expected in accepted['sourceSha256'].items():
        assert source not in known or known[source] == expected, source
        known[source] = expected
new_sources = {'lean/' + m + '.lean' for m in modules}
records, memories, sources, pins = {}, {}, {}, {}
for module in modules:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == plan['internalMemoryCapsMiB'][module]
    verify(record['projectDependencySha256'])
    assert digest('lean/' + module + '.lean') == record['sourceSha256'] == digest(WORK + module + '.lean.txt')
    assert module == plan['auditModule'] or record['diagnosticLines'] == 0
    for path, expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected
        sources[path] = expected
        if path not in new_sources:
            assert known.get(path) == expected, ('Unaccepted dependency', path)
    cap = plan['windowsMemoryCapsMiB'][module]
    memory = memories[module] = read(WORK + module + '-windows-memory-' + str(cap) + '.json')
    assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == record['memoryCapMiB']
    assert memory['windowsJobMemoryCapMiB'] == cap and memory['peakJobMemoryMiB'] <= cap + 4
    for suffix in ('.json', '.log', '.lean.txt', '-windows-memory-' + str(cap) + '.json'):
        pins[WORK + module + suffix] = digest(WORK + module + suffix)
query = (ROOT / (WORK + plan['auditModule'] + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(query)
assert [name for name, _ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('', query).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    if path != 'lean/' + plan['auditModule'] + '.lean':
        assert not re.search(r'\b(?:sorry|admit|axiom)\b', without_comments((ROOT / path).read_text(encoding='utf8')))
assert records[plan['auditModule']]['projectDependencySha256'] == sources == plan['sourceSha256']
assert records[plan['auditModule']]['importGraph'] == plan['fullImportGraph']
assert plan['publicImportsIncluded'] and plan['importGraphMatchesSourceChecks']
for module, expected in plan['fullImportGraph'].items():
    path = 'lean/' + module.replace('.', '/') + '.lean'
    actual = []
    for line in without_comments((ROOT / path).read_text(encoding='utf8')).splitlines():
        header = re.match(r'^(?:public )?import ([\w.]+)\s*$', line)
        if header:
            actual.append(header[1])
        elif re.search(r'\bimport\b', line):
            raise AssertionError(('Unsupported import header', path, line))
    assert actual == expected, path
for module in modules:
    if records[module]['memoryCapMiB'] <= 2048:
        continue
    basis = plan['internalMemoryEvidence'][module]
    failed = read(basis['record'])
    assert failed['exitCode'] != 0 and failed['memoryCapMiB'] == 2048
    assert 'memory_exception' in (ROOT / basis['record']).with_suffix('.log').read_text(encoding='utf8')
    assert all(records[module]['projectDependencySha256'].get(p) == h for p, h in failed['projectDependencySha256'].items())
    if basis['kind'] == 'exact-source':
        assert failed['sourceSha256'] == records[module]['sourceSha256']
        assert failed['setupSha256'] == records[module]['setupSha256']
    else:
        assert basis['kind'] == 'contained-import'
assert set(plan['newTheoremNames']).isdisjoint(read('docs/benchmarks/mathematics-first-proofs.json')['theoremNames'])
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT / (BASE + 'p41-producer-development')).iterdir())
    if p.is_file() and any(p.name.startswith(m + '-') for m in modules)}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5] + '.lean.txt') == read(path)['sourceSha256']
retained = [BASE + 'p41-producer-audit-plan.json', BASE + 'run_p41_producer_source.py',
    BASE + 'run_p41_producer_with_os_cap.py', BASE + 'prepare_p41_producer_audit.py',
    BASE + 'checkpoint_p41_producer_work.py', 'docs/P256_SIGNED_PRODUCER_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
    theoremNames=plan['theoremNames'], checkedExactNames=len(plan['theoremNames']),
    newTheoremNames=plan['newTheoremNames'], newExactNames=len(plan['newTheoremNames']),
    reusedProbabilityNames=plan['reusedProbabilityNames'], sourceModules=plan['modules'],
    freshlyCompiledSourceModules=plan['modules'], sourceSha256=sources, axiomDependencies=axioms,
    sourceChecks=records, windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=pins, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    baselineReceiptSha256={path: digest(path) for path in plan['baselineReceipts']},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']), 3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    completeRepresentativeCoverage=True, bothSignedBoundaryMinimaEnumerated=True,
    completedWordsExcludedAfterPublicReadout=True, nonfinalTruePrefixCoverage=True,
    manualFullAndXObservationExact=True, knownLogProposalManuallyConstructed=True,
    streamingFullReportRefinement=True, retainedObservationHistoryRequired=False,
    initialPrefixAndCounterInvariantsDerived=True,
    maximumRepresentativesPerLabel=104, maximumComparisonsPerAttempt=3432,
    maximumStages=52, maximumPublicTests=1717,
    logicalControllerPayloadBitsPerFrame=737, representativeAbsoluteBoundBits=521,
    weightedKernelModel=True, cpuCycleOrBitComplexityClaim=False,
    wholeRuntimeHeapOrOSMemoryTheorem=False,
    arbitrarySourceWorkCallbackUsed=False, externalEntropyAndReplyPricedSeparately=True,
    actualManualControllerWrongReturnEventEmpty=True,
    wholeFailureProbabilityUnderExplicitAdaptiveLaws=True,
    engineeringAllocation=prior['engineeringAllocation'],
    exhaustivePopulationEnumeration=False,
    populationLawsProvedForPhysicalProducer=False, wholeFailureGuaranteeUnconditional=False,
    completeProducerArithmeticStorageWork=True,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    completeP41R3Probability=True, completeP41R3=True, completeP41=False,
    completeR104d2=False, completeMathematics=False, completeGoal=False,
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    nextTask='R10.4d.2/P3/P41-result-map')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(plan['theoremNames']),
    newNames=len(plan['newTheoremNames']), sourceClosure=len(sources),
    completeP41R3=True, completeP41=False, completeGoal=False)))

"""Accept the P41-R3 probability component; keep producer work open; never execute native challenge code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'p41-reliability-source/'
TARGET = 'docs/benchmarks/p41-signed-reliability-events-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ['finish', 'verify']
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE + 'p41-reliability-audit-plan.json')
assert plan['modules'] == ['P256SignedScanPrefix','P256SignedFailureEvents','P256SignedAdaptiveProbability','P256SignedAdaptiveRecovery','P256SignedReliabilityBudget','P256SignedReliabilityGroup']
assert plan['scopeContract']['id'] == 'P41-R3/probability'
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 51
verify(plan['sourceSha256'])
known = {}
for path in plan['baselineReceipts']:
    receipt = read(path)
    assert receipt['passed']
    known.update(receipt['sourceSha256'])
new_sources = {'lean/' + m + '.lean' for m in
    plan['modules'] + [plan['auditModule']]}
records, memories, sources, pins = {}, {}, {}, {}
for module in plan['modules'] + [plan['auditModule']]:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == plan['internalMemoryCapsMiB'][module]
    verify(record['projectDependencySha256'])
    assert digest('lean/' + module + '.lean') == record['sourceSha256'] == digest(WORK + module + '.lean.txt')
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
    for path, expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected
        sources[path] = expected
        if path not in new_sources:
            assert known[path] == expected, path
    cap = plan['windowsMemoryCapsMiB'][module]
    memory = memories[module] = read(WORK + module + '-windows-memory-' + str(cap) + '.json')
    assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == plan['internalMemoryCapsMiB'][module]
    assert memory['windowsJobMemoryCapMiB'] == cap and memory['peakJobMemoryMiB'] <= cap + 4
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-' + str(cap) + '.json']:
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
assert len(sources) == 574
assert plan['publicImportsIncluded'] and plan['importGraphMatchesSourceChecks']
assert records[plan['auditModule']]['projectDependencySha256'] == plan['sourceSha256']
assert records[plan['auditModule']]['importGraph'] == plan['fullImportGraph']
# Reparse the exact masked source headers, including every public import.
# This is checked against all source-check edges, not inferred from file presence.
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
for module, failure_path in plan['internalMemoryExceptionEvidence'].items():
    failed = read(failure_path)
    current = records[module]
    assert failed['exitCode'] != 0 and failed['memoryCapMiB'] == 2048
    assert failed['sourceSha256'] == current['sourceSha256']
    assert failed['projectDependencySha256'] == current['projectDependencySha256']
    assert failed['importedArtifactSha256'] == current['importedArtifactSha256']
    assert failed['setupSha256'] == current['setupSha256']
    assert 'memory_exception' in (ROOT / failure_path).with_suffix('.log').read_text(encoding='utf8')
assert plan['internalMemoryCapsMiB']['P256SignedReliabilityGroup'] == 3072
assert all(plan['internalMemoryCapsMiB'][m] == 2048 for m in plan['modules'] + [plan['auditModule']] if m != 'P256SignedReliabilityGroup')
assert set(plan['theoremNames']).isdisjoint(read('docs/benchmarks/mathematics-first-proofs.json')['theoremNames'])
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT / (BASE + 'p41-reliability-development')).iterdir())
    if p.is_file() and any(p.name.startswith(m + '-') for m in plan['modules'] + [plan['auditModule']])}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5] + '.lean.txt') == read(path)['sourceSha256']
retained = [BASE + 'p41-reliability-audit-plan.json', BASE + 'run_p41_reliability_source.py',
    BASE + 'run_p41_reliability_with_os_cap.py', BASE + 'checkpoint_p41_signed_reliability_events.py',
    'docs/P256_SIGNED_RELIABILITY_EVENTS_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
    theoremNames=plan['theoremNames'], checkedExactNames=51,
    sourceModules=plan['modules'], freshlyCompiledSourceModules=plan['modules'],
    sourceSha256=sources, axiomDependencies=axioms,
    sourceChecks=records, windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=pins, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    baselineReceiptSha256={path: digest(path) for path in plan['baselineReceipts']},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']), 3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    actualEarlyStoppingScanPrefixesChecked=True,
    firstTrueLabelLossAndRivalExhaustionEventsChecked=True,
    firstBadStageHasGoodPrecedingHistory=True,
    trueCandidateInclusionDerivedFromCanonicalSourceWord=True,
    adaptiveAvailabilityAndDiscriminationMassesSeparate=True,
    noIIDOrDeterministicWalkHazardAssumed=True,
    actualManualControllerWrongReturnEventEmpty=True,
    actualManualControllerWholeFailureIffNoAnswer=True,
    wholeFailureProbabilityUnderExplicitAdaptiveLaws=True,
    wholeFailureBound='52 * (m * error + 33 * contraction^m)',
    engineeringAllocation={'bits':128,'maxStages':52,'maxCandidateLabels':33,
      'attempts':'140*B','progressContraction':'(B-1)/B','blockRange':'1 <= B <= 2^32',
      'perAttemptFalseExclusionMass':'<= 2^-175',
      'exactRetentionVariant':{'attempts':'139*B','blockRange':'B >= 1','falseExclusionMass':0}},
    exhaustivePopulationEnumeration=False,
    primitivePairRateOrPaperMeanUsedAsHazard=False,
    populationLawsProvedForPhysicalProducer=False,
    wholeFailureGuaranteeUnconditional=False,
    completeProducerArithmeticStorageWork=False,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    completeP41R3Probability=True, completeP41R3=False, completeP41=False,
    completeR104d2=False, completeMathematics=False, completeGoal=False,
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    nextTask='R10.4d.2/P3/P41-R3.4')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=51,
    sourceClosure=len(sources), completeP41=False, completeGoal=False)))

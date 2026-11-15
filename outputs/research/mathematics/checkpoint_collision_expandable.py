"""Retain generated expandable-stage mathematics; bridge/diamond remain open."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/'
CHECKS = WORK + 'paper-p1-p15-source/'
TARGET = 'docs/benchmarks/collision-expandable-source-checkpoint.json'
PARENT = 'docs/benchmarks/collision-joux-source-checkpoint.json'
MODULES = ['CollisionCrossController', 'CollisionExpandableController', 'CollisionExpandableSelection']
PREREQUISITES = ['Solution7_53', 'ExpandableFull']
AUDIT = 'AuditCollisionExpandableController'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, value in pins.items():
        assert digest(path) == value, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
parent = read(PARENT)
assert parent['passed'] and not parent['completeGoal']
known = parent['sourceSha256'] | parent['prerequisiteSourceSha256']
verify(known)
verify(parent['reservedSourceSha256'])
verify(parent['toolchainConfigurationSha256'])
verify(parent['nativeReferenceSourceSha256'])
order, graph = dependency_order(MODULES)
assert 'SubgroupHost57' not in order
prerequisites = {}
for module in order:
    if module not in MODULES:
        path = 'lean/' + module + '.lean'
        assert module in PREREQUISITES or (path in known and digest(path) == known[path]), path
        prerequisites[path] = digest(path)
names, sources, records, memories, evidence = [], {}, {}, {}, {}
for module in [*PREREQUISITES, *MODULES]:
    path = 'lean/' + module + '.lean'
    source = (ROOT / path).read_text(encoding='utf8')
    assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b', source, re.M)
    if module in MODULES:
        namespace, = re.findall(r'^namespace (\S+)', source, re.M)
        names.extend(namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M))
        sources[path] = digest(path)
    record = records[module] = read(CHECKS + module + '.json')
    assert record['exitCode'] == record['diagnosticLines'] == 0
    assert record['memoryCapMiB'] == 2048 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == digest(path)
    verify({'lean/' + name + '.lean': value for name, value in record['projectDependencySha256'].items()})
    cap = 2048 if module in PREREQUISITES else 3072
    memory_path = CHECKS + module + '-windows-memory-' + str(cap) + '.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['peakJobMemoryMiB'] < cap + 4
    for path in [CHECKS + module + '.json', CHECKS + module + '.log', memory_path]:
        evidence[path] = digest(path)
assert len(names) == len(set(names)) == 25
assert read(WORK + 'collision-expandable-plan.json') == dict(modules=MODULES, theoremNames=names, theorems=25)
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in MODULES) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in names))
sources[audit_path] = digest(audit_path)
query = read(CHECKS + AUDIT + '.json')
assert query['exitCode'] == 0 and query['sourceStableDuringCompilation'] and query['memoryCapMiB'] == 2048
assert query['sourceSha256'] == sources[audit_path]
verify({'lean/' + name + '.lean': value for name, value in query['projectDependencySha256'].items()})
query_memory = read(CHECKS + AUDIT + '-windows-memory-3072.json')
assert query_memory['exitCode'] == 0 and query_memory['peakJobMemoryMiB'] < 3076
log = (ROOT / (CHECKS + AUDIT + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    values = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
    assert values <= ALLOWED_AXIOMS, (name, values)
    axioms[name] = sorted(values)
for path in [CHECKS + AUDIT + '.json', CHECKS + AUDIT + '.log', CHECKS + AUDIT + '-windows-memory-3072.json']:
    evidence[path] = digest(path)
baseline = parent['initialCapBaselineReuse']['CollisionJouxController']
verify(baseline['baselineEvidenceSha256'])
for module in [*MODULES, AUDIT]:
    closure, _ = dependency_order([module])
    assert set(baseline['containedBaselineModules']) <= set(closure)
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
                   for path in sorted((ROOT / WORK / 'collision-expandable-development').glob('*')) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
retained = [WORK + name for name in ['checkpoint_collision_expandable.py',
    'run_collision_expandable_source.py', 'run_collision_expandable_with_os_cap.py', 'collision-expandable-plan.json']]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3', modules=MODULES,
    theorems=25, theoremNames=names, sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    freshlyCompiledPrerequisites=PREREQUISITES, projectImportGraph=graph,
    sourceCompilation=records, sourceCheckEvidenceSha256=evidence, windowsMemoryEvidence=memories,
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in MODULES), 3),
    prerequisiteCompilerSeconds=round(sum(records[module]['seconds'] for module in PREREQUISITES), 3),
    exactNameAxiomQuery=query, exactNameQueryMemory=query_memory, axiomDependencies=axioms,
    initialCapBaselineReuse={module: baseline for module in [*MODULES, AUDIT]},
    developmentEvidenceSha256=development, retainedEvidenceSha256={path: digest(path) for path in retained},
    parentReceiptSha256={PARENT: digest(PARENT)}, reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    nativeReferenceSourceSha256=parent['nativeReferenceSourceSha256'],
    cachedCrossOutputProved=True, allDoublingBatchesCounted=True, crossExhaustionCharacterized=True,
    generatedExpandableStagesProved=True, allExpandableLengthsProved=True,
    constructiveBinarySelectionProved=True, completeStageCompressionWorkProved=True,
    stageCompletionRequiresExplicitIntersections=True, actualAesIntersectionLawProved=False,
    targetBridgeSuffixControllerProved=False, fullExpandableProgramProved=False,
    algorithmicCorrespondenceOnly=True, nativeAstOrRuntimeVerified=False,
    nativeCounterTelemetryStillRequiresHandoff=True, completeR104b1=True, completeR104b2=False,
    fullP16P18ConstructionAcceptance=False, completeR104b=False, completeA6e2=False,
    completeMathematics=False, completeGoal=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    remaining=['Actual target-table/bridge/suffix and final-distinctness/verification controller',
               'Generated diamond/controller, rejection/path/commitment and complete work report',
               'P16-P18 full failure-event/law acceptance, then P19-P24 manifest'],
    nextExecutionTask='R10.4b.2',
    sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc', 'sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', componentOnly=True, theorems=25,
    prerequisites=len(prerequisites), sourceCompilerSeconds=receipt['sourceCompilerSeconds'],
    prerequisiteCompilerSeconds=receipt['prerequisiteCompilerSeconds'], querySeconds=query['seconds'],
    completeR104b2=False, completeGoal=False)))

"""Check generated multicollision/cascade mathematics, not the full paper gate."""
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
TARGET = 'docs/benchmarks/collision-joux-source-checkpoint.json'
MODULES = ['CollisionJouxController', 'CollisionJouxPrefixes', 'CollisionByteMessages',
           'CollisionGeneratedSearch', 'CollisionCascadeController', 'CollisionCascadePublic']
FRESH_PREREQUISITES = ['Solution7_52', 'JouxFull']
AUDIT = 'AuditCollisionJouxController'
PARENTS = ['docs/benchmarks/paper-scope-p1-p15.json',
           'docs/benchmarks/collision-search-source-checkpoint.json',
           'docs/benchmarks/collision-representation-source-checkpoint.json']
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
parents = [read(path) for path in PARENTS]
known = {}
for parent in parents:
    assert parent['passed'] and not parent['completeGoal']
    known.update(parent['sourceSha256'] | parent.get('prerequisiteSourceSha256', {}))
verify(known)
reserved = parents[-1]['reservedSourceSha256']
configuration = parents[-1]['toolchainConfigurationSha256']
verify(reserved)
verify(configuration)
order, graph = dependency_order(MODULES)
assert 'SubgroupHost57' not in order
prerequisites = {}
for module in order:
    if module not in MODULES:
        path = 'lean/' + module + '.lean'
        if module not in FRESH_PREREQUISITES:
            assert path in known and digest(path) == known[path], path
        prerequisites[path] = digest(path)

names, sources, records, evidence, memories = [], {}, {}, {}, {}
for module in [*FRESH_PREREQUISITES, *MODULES]:
    path = 'lean/' + module + '.lean'
    source = (ROOT / path).read_text(encoding='utf8')
    assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b', source, re.M)
    if module in MODULES:
        namespace, = re.findall(r'^namespace (\S+)', source, re.M)
        names.extend(namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M))
        sources[path] = digest(path)
    record = records[module] = read(CHECKS + module + '.json')
    assert record['exitCode'] == record['diagnosticLines'] == 0
    assert record['sourceSha256'] == digest(path) and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    verify({'lean/' + name + '.lean': value for name, value in record['projectDependencySha256'].items()})
    cap = 2048 if module == 'Solution7_52' else 3072
    budget = memories[module] = read(CHECKS + module + '-windows-memory-' + str(cap) + '.json')
    assert budget['exitCode'] == 0 and budget['peakJobMemoryMiB'] < cap + 4
    for path in [CHECKS + module + '.json', CHECKS + module + '.log',
                 CHECKS + module + '-windows-memory-' + str(cap) + '.json']:
        evidence[path] = digest(path)
assert len(names) == len(set(names)) == 44
plan = read(WORK + 'collision-joux-plan.json')
assert plan == dict(modules=MODULES, theoremNames=names, theorems=44)

audit_path = 'lean/' + AUDIT + '.lean'
expected = ''.join('import ' + module + '\n' for module in MODULES) + '\n' + ''.join(
    '#print axioms ' + name + '\n' for name in names)
assert (ROOT / audit_path).read_text(encoding='utf8') == expected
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

# The unchanged counter module is a contained import baseline for all six
# new roots and the audit. No exact-target 2048 attempt is claimed for them.
baseline_module = 'CollisionCounterEncoding'
baseline_prefix = WORK + 'collision-representation-development/CollisionCounterEncoding-21a3ec5b62aa'
baseline_record = read(baseline_prefix + '-1-2p998.json')
baseline_memory = read(baseline_prefix + '-windows-memory-2048.json')
assert baseline_record['sourceSha256'] == digest('lean/' + baseline_module + '.lean')
assert baseline_record['exitCode'] != 0 and baseline_memory['peakJobMemoryMiB'] >= 2040
verify({'lean/' + name + '.lean': value for name, value in baseline_record['projectDependencySha256'].items()})
baseline_order, _ = dependency_order([baseline_module])
baseline_reuse = {}
for module in [*MODULES, AUDIT]:
    closure, _ = dependency_order([module])
    assert set(baseline_order) <= set(closure)
    baseline_reuse[module] = dict(initialOsCapMiB=3072, exactTarget2048Attempt=False,
                                 containedBaselineModules=baseline_order,
                                 baselineReceipt=PARENTS[-1],
                                 baselineEvidenceSha256={path: digest(path) for path in [
                                     baseline_prefix + '-1-2p998.json', baseline_prefix + '-1-2p998.log',
                                     baseline_prefix + '-windows-memory-2048.json']})

if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
                   for path in sorted((ROOT / WORK / 'collision-joux-development').glob('*')) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
joux_lower = read(CHECKS + 'JouxFull-windows-memory-2048.json')
assert joux_lower['exitCode'] != 0 and joux_lower['peakJobMemoryMiB'] >= 2040
evidence[CHECKS + 'JouxFull-windows-memory-2048.json'] = digest(CHECKS + 'JouxFull-windows-memory-2048.json')
retained = [WORK + name for name in ['checkpoint_collision_joux.py', 'run_collision_joux_source.py',
                                    'run_collision_joux_with_os_cap.py', 'collision-joux-plan.json']]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3', modules=MODULES,
    theorems=44, theoremNames=names, sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    freshlyCompiledPrerequisites=FRESH_PREREQUISITES, projectImportGraph=graph,
    sourceCompilation=records, sourceCheckEvidenceSha256=evidence, windowsMemoryEvidence=memories,
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in MODULES), 3),
    prerequisiteCompilerSeconds=round(sum(records[module]['seconds'] for module in FRESH_PREREQUISITES), 3),
    exactNameAxiomQuery=query, exactNameQueryMemory=query_memory, axiomDependencies=axioms,
    initialCapBaselineReuse=baseline_reuse, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    parentReceiptSha256={path: digest(path) for path in PARENTS}, reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration,
    nativeReferenceSourceSha256=parents[-1]['nativeReferenceSourceSha256'],
    generatedMulticollisionControllerProved=True, cachedOutputStateAdvanceProved=True,
    nativeMaterializationOrderProved=True, fixedWidthByteDistinctnessProved=True,
    earlyStoppingCascadeControllerProved=True, constantFreeLevelCeilingProved=True,
    manualCascadeMaximumLevels=17, ordinaryLengthPaddingProved=True,
    completeCascadeModelWorkProved=True, manualCascadeWrongOrNoneEventEmpty=True,
    algorithmicCorrespondenceOnly=True, nativeAstOrRuntimeVerified=False,
    nativeCounterTelemetryStillRequiresHandoff=True, completeR104b1=True,
    completeR104b2=False, fullP16P18ConstructionAcceptance=False,
    completeR104b=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    remaining=['Generated expandable-stage controller, bridge/suffix and complete work report',
               'Generated diamond controller, rejection/path/commitment and complete work report',
               'P16-P18 full failure-event/law acceptance, then P19-P24 manifest'],
    nextExecutionTask='R10.4b.2',
    sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
verify(receipt['nativeReferenceSourceSha256'])
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc', 'sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', componentOnly=True, theorems=44,
    prerequisites=len(prerequisites), sourceCompilerSeconds=receipt['sourceCompilerSeconds'],
    prerequisiteCompilerSeconds=receipt['prerequisiteCompilerSeconds'], querySeconds=query['seconds'],
    completeR104b2=False, completeGoal=False)))

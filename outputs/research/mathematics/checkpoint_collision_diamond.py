"""Accept the construction/work unit, not its remaining probability/paper gate."""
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
TARGET = 'docs/benchmarks/collision-construction-work-source-checkpoint.json'
PLAN = WORK + 'collision-diamond-plan.json'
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
plan = read(PLAN)
modules, names = plan['modules'], plan['theoremNames']
assert len(modules) == 8 and len(names) == len(set(names)) == 57
parents = [read(path) for path in plan['parentReceipts']]
known = {}
old_modules, old_names = [], []
for parent in parents:
    assert parent['passed'] and not parent['completeGoal']
    known.update(parent['sourceSha256'] | parent.get('prerequisiteSourceSha256', {}))
    old_modules += parent['modules']
    old_names += parent['theoremNames']
    verify(parent['sourceCheckEvidenceSha256'])
verify(known)
parent = parents[-1]
for field in ['reservedSourceSha256', 'toolchainConfigurationSha256', 'nativeReferenceSourceSha256']:
    verify(parent[field])
assert plan['fullWorkModules'] == old_modules + modules
assert plan['fullWorkTheoremNames'] == old_names + names
assert len(set(plan['fullWorkModules'])) == len(plan['fullWorkModules']) == 29
assert len(set(plan['fullWorkTheoremNames'])) == len(plan['fullWorkTheoremNames']) == 267
order, graph = dependency_order(plan['fullWorkModules'])
assert 'SubgroupHost57' not in order
prerequisites = {}
for module in order:
    if module not in modules:
        path = 'lean/' + module + '.lean'
        assert module == 'Solution7_54' or (path in known and digest(path) == known[path]), path
        prerequisites[path] = digest(path)
sources, records, memories, evidence, found_names = {}, {}, {}, {}, []
for module in ['Solution7_54', *modules]:
    path = 'lean/' + module + '.lean'
    source = (ROOT / path).read_text(encoding='utf8')
    assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b', source, re.M)
    if module in modules:
        namespace, = re.findall(r'^namespace (\S+)', source, re.M)
        found_names.extend(namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M))
        sources[path] = digest(path)
    record = records[module] = read(CHECKS + module + '.json')
    assert record['exitCode'] == record['diagnosticLines'] == 0
    assert record['sourceSha256'] == digest(path) and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    verify({'lean/' + name + '.lean': value for name, value in record['projectDependencySha256'].items()})
    cap = 2048 if module == 'Solution7_54' else 3072
    memory_path = CHECKS + module + '-windows-memory-' + str(cap) + '.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['peakJobMemoryMiB'] < cap + 4
    for path in [CHECKS + module + '.json', CHECKS + module + '.log', memory_path]:
        evidence[path] = digest(path)
assert found_names == names


def check_query(module, roots, expected_names):
    path = 'lean/' + module + '.lean'
    assert (ROOT / path).read_text(encoding='utf8') == (
        ''.join('import ' + root + '\n' for root in roots) + '\n' +
        ''.join('#print axioms ' + name + '\n' for name in expected_names))
    sources[path] = digest(path)
    query = read(CHECKS + module + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation'] and query['memoryCapMiB'] == 2048
    assert query['sourceSha256'] == sources[path]
    verify({'lean/' + name + '.lean': value for name, value in query['projectDependencySha256'].items()})
    memory = read(CHECKS + module + '-windows-memory-3072.json')
    assert memory['exitCode'] == 0 and memory['peakJobMemoryMiB'] < 3076
    log = (ROOT / (CHECKS + module + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == expected_names and not DEPENDENCIES.sub('', log).strip()
    axioms = {}
    for name, raw in found:
        values = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
        assert values <= ALLOWED_AXIOMS, (name, values)
        axioms[name] = sorted(values)
    for path in [CHECKS + module + '.json', CHECKS + module + '.log', CHECKS + module + '-windows-memory-3072.json']:
        evidence[path] = digest(path)
    return dict(source=query, memory=memory, axioms=axioms)


new_query = check_query('AuditCollisionDiamond', modules, names)
full_query = check_query('AuditCollisionConstructionWork', plan['fullWorkModules'], plan['fullWorkTheoremNames'])
baseline = parents[2]['initialCapBaselineReuse']['CollisionJouxController']
verify(baseline['baselineEvidenceSha256'])
for module in [*modules, 'AuditCollisionDiamond', 'AuditCollisionConstructionWork']:
    closure, _ = dependency_order([module])
    assert set(baseline['containedBaselineModules']) <= set(closure)
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
                   for path in sorted((ROOT / WORK / 'collision-diamond-development').glob('*')) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
retained = [WORK + name for name in ['checkpoint_collision_diamond.py', 'run_collision_diamond_source.py',
    'run_collision_diamond_with_os_cap.py', 'collision-diamond-plan.json']]
retained += ['docs/COLLISION_NATIVE_HANDOFF.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3', modules=modules,
    theorems=57, theoremNames=names, sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    freshlyCompiledPrerequisites=['Solution7_54'], projectImportGraph=graph,
    sourceCompilation=records, sourceCheckEvidenceSha256=evidence, windowsMemoryEvidence=memories,
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in modules), 3),
    prerequisiteCompilerSeconds=records['Solution7_54']['seconds'],
    exactNameAxiomQuery=new_query, fullWorkAxiomQuery=full_query,
    fullWorkModules=plan['fullWorkModules'], fullWorkTheorems=267,
    fullWorkTheoremNames=plan['fullWorkTheoremNames'],
    fullWorkSourceSha256={path: digest(path) for path in ['lean/' + module + '.lean' for module in plan['fullWorkModules']]},
    fullWorkSourceChecksReusedByExactHash=True, freshCombinedSourceBuild=False,
    initialCapBaselineReuse={module: baseline for module in [*modules, 'AuditCollisionDiamond', 'AuditCollisionConstructionWork']},
    developmentEvidenceSha256=development, retainedEvidenceSha256={path: digest(path) for path in retained},
    parentReceiptSha256={path: digest(path) for path in plan['parentReceipts']},
    reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    nativeReferenceSourceSha256=parent['nativeReferenceSourceSha256'],
    generatedDiamondMergesAndLevelsProved=True, failedAttemptWorkRetained=True,
    parentBitmapAndPhysicalEdgesProved=True, completeGeneratedPathsProved=True,
    shapeFailureExcludedOnAdmittedSourceDomain=True, commitBeforePrefixProved=True,
    byteLengthAndPrefixPreservationProved=True, completeOfflineOnlineWorkProved=True,
    generatedPayloadAndDenseSparseStorageProved=True, duplicateParentCounterexampleChecked=True,
    sourceSizedLeafEncoderProved=True, nativeCounterAndAdmissionHandoff='docs/COLLISION_NATIVE_HANDOFF.md',
    heapRuntimeOrNativeAstVerified=False, concreteAesSamplingLawProved=False,
    allP16P18CompletionLawsAccepted=False, unconditionalChallenge53Or54FailureBoundProved=False,
    completeR104b1=True, completeR104b2=True, completeR104b3=False,
    fullP16P18ConstructionAcceptance=False, completeR104b=False, completeA6e2=False,
    completeMathematics=False, completeGoal=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    remaining=['R10.4b.3: full P16-P18 failure-event/law and paper acceptance',
               'R10.4b.4-6: Wang/Naito, accepted conditional RC4 and nine-ID manifest',
               'Native total-counter/admission/reliability follow-up remains separately named'],
    nextExecutionTask='R10.4b.3',
    sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc', 'sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', newTheorems=57,
    fullWorkTheorems=267, fullWorkModules=29, prerequisites=len(prerequisites),
    sourceCompilerSeconds=receipt['sourceCompilerSeconds'], querySeconds=new_query['source']['seconds'],
    fullQuerySeconds=full_query['source']['seconds'], completeR104b2=True, completeR104b=False, completeGoal=False)))

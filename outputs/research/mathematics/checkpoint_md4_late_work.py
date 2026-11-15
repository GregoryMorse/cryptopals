"""Verify the complete late host schedule and full MD4 preparation price producer."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'paper-p1-p15-source/'
PARENT = 'docs/benchmarks/md4-b5-work-source-checkpoint.json'
PRIOR = 'docs/benchmarks/md4-full-work-source-checkpoint.json'
TARGET = 'docs/benchmarks/md4-late-work-source-checkpoint.json'
MAP = 'docs/MD4_LATE_WORK_COMPONENT.md'
PLAN = BASE + 'md4-late-work-audit-plan.json'
AUDIT = 'AuditMD4LateWork55'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, NAMESPACE, THEOREM, without_comments, UNPROVED


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
assert read(BASE + 'controller-wip.json')['liveOwnedProcess'] is None
parent, prior, plan = read(PARENT), read(PRIOR), read(PLAN)
for component in [parent, prior]:
    assert component['passed'] and not component['completeGoal']
    for field in ['sourceSha256', 'prerequisiteSourceSha256', 'sourceCheckEvidenceSha256',
                  'developmentEvidenceSha256', 'retainedEvidenceSha256', 'reservedSourceSha256',
                  'toolchainConfigurationSha256', 'parentReceiptSha256']:
        verify(component[field])
assert parent['completeThroughB5ScheduleProved']
modules = ['MD4LateCompositionWork55', 'MD4SignedRepairWork55', 'MD4LateBranchWork55', 'MD4LateLoopsWork55', 'MD4LateWork55', 'MD4PreparationWork55']
assert plan['modules'] == modules
sources, names = {}, []
for module in modules:
    path = 'lean/' + module + '.lean'
    text = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not UNPROVED.search(text)
    namespace, = NAMESPACE.findall(text)
    names.extend(namespace + '.' + name for name in THEOREM.findall(text))
    sources[path] = digest(path)
assert len(names) == len(set(names)) == 56 and names == plan['theoremNames']
old_names = []
for path in ['docs/benchmarks/md4-paper-extensions-source-checkpoint.json', 'docs/benchmarks/md4-paper124-source-checkpoint.json', PRIOR, 'docs/benchmarks/md4-step-work-source-checkpoint.json', 'docs/benchmarks/md4-d5-work-source-checkpoint.json', 'docs/benchmarks/md4-c5-work-source-checkpoint.json', PARENT]:
    old = read(path)
    old_names += old['fullJoinedTheoremNames'] if 'fullJoinedTheoremNames' in old else old['theoremNames']
assert len(old_names) == len(set(old_names)) == 2643 and not set(names).intersection(old_names)
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in modules) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in names))
sources[audit_path] = digest(audit_path)
order, graph = dependency_order([AUDIT])
assert order == plan['order'] and len(order) == 160 and 'SubgroupHost57' not in order
known = prior['sourceSha256'] | prior['prerequisiteSourceSha256'] | parent['sourceSha256'] | parent['prerequisiteSourceSha256'] | sources
prerequisites = {}
for module in order:
    path = 'lean/' + module + '.lean'
    assert path in known and digest(path) == known[path] == plan['sourceSha256'][path], path
    if module not in [*modules, AUDIT]:
        prerequisites[path] = known[path]
assert len(prerequisites) == 153
records, memories, evidence = {}, {}, {}
for module in [*modules, AUDIT]:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == sources['lean/' + module + '.lean']
    assert record['memoryCapMiB'] == 2048
    verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    if module != AUDIT:
        assert record['diagnosticLines'] == 0
        assert not (ROOT / (WORK + module + '.log')).read_text(encoding='utf8').strip()
    cap = 2048 if module == modules[0] else 3072
    path = WORK + module + '-windows-memory-' + str(cap) + '.json'
    memory = memories[module] = read(path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap + 4
    if cap == 3072:
        closure, _ = dependency_order([module])
        assert 'MD4ModificationCore' in closure
    for path in [WORK + module + '.json', WORK + module + '.log', path]:
        evidence[path] = digest(path)
log = (ROOT / (WORK + AUDIT + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT / (BASE + 'md4-late-work-development')).iterdir()) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
retained = [MAP, PLAN, BASE + 'checkpoint_md4_late_work.py', BASE + 'run_md4_late_work_source.py', BASE + 'run_md4_late_work_with_os_cap.py']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    componentOnly=True, toolchain=parent['toolchain'], modules=modules, theorems=56, theoremNames=names,
    sourceSha256=sources, prerequisiteSourceSha256=prerequisites, projectImportGraph=graph,
    sourceCompilation=records, windowsMemoryEvidence=memories, sourceCheckEvidenceSha256=evidence,
    axiomDependencies=axioms, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in modules), 3),
    exactNameQuerySeconds=records[AUDIT]['seconds'], parentReceiptSha256={PARENT: digest(PARENT), PRIOR: digest(PRIOR)},
    reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    initialLargerCapBaselineReuse=parent['initialLargerCapBaselineReuse'],
    priorReceiptUnionNames=2643, disjointNewNames=56, checkedReceiptUnionNames=2699,
    freshJoined2699Query=False, freshCombinedSourceBuild=False,
    correctedPaper124CollisionProved=True, completeWeightedOuterWorkProved=True,
    completeInitialWritesAndA5ScheduleProved=True,
    completeThroughD5ScheduleProved=True, completeThroughC5ScheduleProved=True,
    completeThroughB5ScheduleProved=True,
    skippedRepairForwardSlope=6, skippedRepairForwardOffset=17, skippedRepairInverseCap=3,
    signedSkippedRepairForwardSlope=7, signedSkippedRepairForwardOffset=18,
    lateA6ForwardCap=138, lateA6InverseCap=9, lateD6ForwardCap=95, lateD6InverseCap=3,
    lateC6LowForwardCap=252, lateC6LowInverseCap=6, lateHighForwardCap=45, lateHighInverseCap=0,
    lateForwardCap=530, lateInverseCap=18, lateUnitStepCap=548,
    preparationForwardCap=4352, preparationInverseCap=88, preparationUnitStepCap=4440,
    preparationValueEqualsHostProgramProved=True, preparationSuccessfulForEveryBlock=True,
    preparationExecutableSourceRefinementProved=True, preparationArbitraryNaturalStepPricesProved=True,
    actualGuardFreeLateSourcePriced=True, completeLateHostScheduleProved=True,
    completePreparation=True, fullPrimitiveStepScheduleProved=False,
    completeW2=True, completeW3=False, completeW4=False, completeR104b4=False,
    completeR104b=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
    nativeCodeChanged=False, nativeCodeExecuted=False, nextExecutionTask='R10.4b.4',
    nextMathematicalObligation='W3.c: independent verifier schedule prices; W3.d complete cost composition; then W4-W5')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', newTheorems=56,
    completePreparation=True, completeW3=False, completeR104b4=False, completeGoal=False)))

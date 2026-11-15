"""Accept only the corrected-paper source/name component, not the whole MD4 gate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'paper-p1-p15-source/'
PARENT = 'docs/benchmarks/md4-paper-extensions-source-checkpoint.json'
TARGET = 'docs/benchmarks/md4-paper124-source-checkpoint.json'
MAP = 'docs/MD4_PAPER124_WORK.md'
AUDIT = 'AuditMD4Paper124'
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
parent = read(PARENT)
assert parent['passed'] and not parent['completeGoal']
for field in ['sourceSha256', 'prerequisiteSourceSha256', 'sourceCheckEvidenceSha256',
              'developmentEvidenceSha256', 'retainedEvidenceSha256',
              'reservedSourceSha256', 'toolchainConfigurationSha256', 'parentReceiptSha256']:
    verify(parent[field])
plan = read(BASE + 'md4-paper124-source-plan.json')
audit_plan = read(BASE + 'md4-paper124-audit-plan.json')
completed = read(BASE + 'md4-paper124-complete.json')
modules = plan['modules']
assert len(modules) == 27 and audit_plan['modules'] == modules
assert completed['passed'] and completed['checked'] == 27 and completed['modules'] == modules
verify(plan['originalSourceSha256'])
sources, names = {}, []
for module in modules:
    path = 'lean/' + module + '.lean'
    text = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not UNPROVED.search(text), path
    namespace, = NAMESPACE.findall(text)
    names.extend(namespace + '.' + name for name in THEOREM.findall(text))
    sources[path] = digest(path)
assert sources == plan['newSources']
assert len(names) == len(set(names)) == 239 and names == audit_plan['theoremNames']
parent_names = parent['fullJoinedTheoremNames']
assert not set(names).intersection(parent_names)
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in modules) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in names))
sources[audit_path] = digest(audit_path)
order, graph = dependency_order([AUDIT])
assert len(order) == 82 and 'SubgroupHost57' not in order and 'MD4CompleteWork55' not in order
known = parent['sourceSha256'] | parent['prerequisiteSourceSha256'] | sources
prerequisites = {}
for module in order:
    path = 'lean/' + module + '.lean'
    assert path in known and digest(path) == known[path], path
    if module not in [*modules, AUDIT]:
        prerequisites[path] = known[path]
assert len(prerequisites) == 54
records, memories, evidence = {}, {}, {}
for module in [*modules, AUDIT]:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == sources['lean/' + module + '.lean']
    verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    if module != AUDIT:
        assert record == completed['sourceCompilation'][module]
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
endpoint = 'Cryptopals.MD4Paper124Collision55.corrected_paper_collision'
assert names[-1] == endpoint
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT / (BASE + 'md4-paper124-development')).iterdir()) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
retained = [MAP, BASE + 'checkpoint_md4_paper124.py'] + [BASE + name for name in [
    'md4-paper124-repair-plan.json', 'md4-paper124-source-plan.json',
    'md4-paper124-audit-plan.json', 'md4-paper124-complete.json',
    'prepare_md4_paper124_sources.py', 'run_md4_paper124_batch.py',
    'run_md4_paper124_source.py', 'run_md4_paper124_with_os_cap.py',
    'run_md4_paper124_audit_source.py', 'run_md4_paper124_audit_with_os_cap.py']]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    componentOnly=True, toolchain=parent['toolchain'], modules=modules, theorems=239,
    theoremNames=names, sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    projectImportGraph=graph, sourceCompilation=records, windowsMemoryEvidence=memories,
    sourceCheckEvidenceSha256=evidence, axiomDependencies=axioms,
    developmentEvidenceSha256=development, retainedEvidenceSha256={path: digest(path) for path in retained},
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in modules), 3),
    exactNameQuerySeconds=records[AUDIT]['seconds'], parentReceiptSha256={PARENT: digest(PARENT)},
    reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    initialLargerCapBaselineReuse=parent['initialLargerCapBaselineReuse'],
    priorNames=2064, disjointNewNames=239, checkedReceiptUnionNames=2303,
    freshJoined2303Query=False, freshCombinedSourceBuild=False,
    correctedPaper124CollisionEndpoint=endpoint, correctedPaper124CollisionProved=True,
    sourceOnlyShieldsRequired=False, correctedPathInhabitedProved=True, completeW2=True,
    completeW3=False, completeR104b4=False, completeR104b=False, completeA6e2=False,
    completeMathematics=False, completeGoal=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    nextExecutionTask='R10.4b.4', nextMathematicalObligation='W3: complete outer work; then W4-W5')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', newTheorems=239,
    completeW2=True, completeR104b4=False, completeGoal=False)))

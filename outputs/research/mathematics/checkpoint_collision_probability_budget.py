"""Check the budget component; this does not accept the P16-P18 law gate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
CHECKS = BASE + 'paper-p1-p15-source/'
TARGET = 'docs/benchmarks/collision-probability-budget-source-checkpoint.json'
PARENT = 'docs/benchmarks/collision-search-source-checkpoint.json'
MAP = 'docs/COLLISION_PROBABILITY_BUDGET_WORK.md'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
parent = read(PARENT)
assert parent['passed'] and not parent['completeGoal']
for key in ['sourceSha256', 'prerequisiteSourceSha256', 'reservedSourceSha256',
            'toolchainConfigurationSha256', 'sourceCheckEvidenceSha256']:
    verify(parent[key])
module, audit = 'CollisionProbabilityBudget', 'AuditCollisionProbabilityBudget'
source_path = 'lean/' + module + '.lean'
source = (ROOT / source_path).read_text(encoding='utf8')
assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b', source, re.M)
namespace, = re.findall(r'^namespace (\S+)', source, re.M)
names = [namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M)]
assert len(names) == len(set(names)) == 11
audit_path = 'lean/' + audit + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    'import ' + module + '\n\n' + ''.join('#print axioms ' + name + '\n' for name in names))
order, graph = dependency_order([audit])
assert 'SubgroupHost57' not in order
known = parent['sourceSha256'] | parent['prerequisiteSourceSha256']
prerequisites = {}
for imported in order:
    if imported in (module, audit):
        continue
    path = 'lean/' + imported + '.lean'
    assert path in known and digest(path) == known[path], path
    prerequisites[path] = known[path]
sources = {path: digest(path) for path in [source_path, audit_path]}
records, memories, evidence = {}, {}, {}
for name in (module, audit):
    record = records[name] = read(CHECKS + name + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == digest('lean/' + name + '.lean')
    assert record['memoryCapMiB'] == 2048
    verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    memory_path = CHECKS + name + '-windows-memory-3072.json'
    memory = memories[name] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == 3072
    assert memory['peakJobMemoryMiB'] < 3072 + 4
    for path in [CHECKS + name + '.json', CHECKS + name + '.log', memory_path]:
        evidence[path] = digest(path)
assert records[module]['diagnosticLines'] == 0
assert not (ROOT / (CHECKS + module + '.log')).read_text(encoding='utf8').strip()
log = (ROOT / (CHECKS + audit + '.log')).read_text(encoding='utf8')
matches = list(DEPENDENCIES.finditer(log))
assert [match.group(1) for match in matches] == names
assert not DEPENDENCIES.sub('', log).strip()
axioms = {}
for match in matches:
    used = {part.strip() for part in (match.group(2) or '').split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[match.group(1)] = sorted(used)
development_folder = ROOT / BASE / 'collision-reliability-development'
development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
               for path in sorted(development_folder.iterdir()) if path.is_file()}
failures = []
for path in development:
    if path.endswith('.json') and '-windows-memory-' not in path:
        record = read(path)
        if record.get('sourceSha256') == sources[source_path] and record.get('exitCode'):
            failures.append(path)
assert failures, 'Retain exact-current-source lower-cap failure'
failure, = [path for path in failures if '1p878' in path]
failure_record = read(failure)
assert failure_record['memoryCapMiB'] == 2048 and failure_record['sourceStableDuringCompilation']
memory_failure_path = BASE + 'collision-reliability-development/' + module + '-' + sources[source_path][:12] + '-windows-memory-2048.json'
assert read(memory_failure_path)['exitCode'] != 0
assert 'out of memory' in (ROOT / failure.replace('.json', '.log')).read_text(encoding='utf8')
helpers = [BASE + 'checkpoint_collision_probability_budget.py',
           BASE + 'run_collision_reliability_source.py', BASE + 'run_collision_reliability_with_os_cap.py', MAP]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
    pureMathematicsOnly=True, toolchain=parent['toolchain'], modules=[module], theorems=11,
    theoremNames=names, sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    projectImportGraph=graph, sourceCompilation=records, windowsMemoryEvidence=memories,
    sourceCheckEvidenceSha256=evidence, axiomDependencies=axioms,
    sourceCompilerSeconds=records[module]['seconds'], exactNameQuerySeconds=records[audit]['seconds'],
    developmentEvidenceSha256=development, retainedEvidenceSha256={path: digest(path) for path in helpers},
    parentReceiptSha256={PARENT: digest(PARENT)}, reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    largerCapJustification=dict(sourceExactLowerCapFailure=failure,
        sourceExactLowerCapMemory=memory_failure_path, queryUsesContainedImportBaseline=module,
        auditClosureContainsBudget=module in order, exactAudit2048AttemptClaimed=False),
    adaptiveFiniteChoiceBudgetProved=True, actualOccupiedTargetCountBudgetProved=True,
    rate6Event1024Attempt23ArithmeticProved=True,
    actualCrossSearchRate6Proved=False, selectionUniformityProved=False,
    actualRetryControllerConnected=False, concreteAesSamplingLawProved=False,
    fullP16P18ConstructionAcceptance=False, completeR104b3=False, completeR104b=False,
    completeA6e2=False, completeMathematics=False, completeGoal=False,
    freshCombinedSourceBuild=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    nextExecutionTask='R10.4b.3', remaining=['Uniform finite-stream counting',
        'First-hit output-label symmetry and duplicate-parent event',
        'Fresh bounded retry controller, complete event/work composition',
        'P16-P18 paper version/result and errata acceptance'])
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', theorems=11,
    sourceCompilerSeconds=receipt['sourceCompilerSeconds'], querySeconds=receipt['exactNameQuerySeconds'],
    completeR104b3=False, completeGoal=False)))

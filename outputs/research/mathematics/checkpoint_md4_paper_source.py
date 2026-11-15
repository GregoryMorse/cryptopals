"""Retain the fresh MD4 corpus source checks and joined exact-name audit."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'paper-p1-p15-source/'
TARGET = 'docs/benchmarks/md4-paper-source-checkpoint.json'
PARENT = 'docs/benchmarks/paper-scope-p16-p18.json'
PLAN = BASE + 'md4-paper-source-plan.json'
AUDIT_PLAN = BASE + 'md4-paper-audit-plan.json'
AUDIT = 'AuditMD4PaperSource'
SHARED = ['Hex', 'Solution1_2', 'MerkleDamgard', 'Search', 'Solution1_3', 'Solution4_30', 'Reliability']
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments, UNPROVED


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
parent, plan, audit_plan = read(PARENT), read(PLAN), read(AUDIT_PLAN)
assert parent['passed'] and parent['completeR104b3'] and not parent['completeGoal']
verify(parent['reservedSourceSha256'])
verify(parent['toolchainConfigurationSha256'])
complete = read(BASE + 'md4-paper-source-complete.json')
assert complete['passed'] and complete['checked'] == complete['total'] == 151
assert complete['sourceSha256'] == plan['sourceSha256']
assert len(plan['roots']) == 143
order, graph = dependency_order(audit_plan['modules'])
assert order == plan['order'] and len(order) == 151
assert 'SubgroupHost57' not in order
source_pins, records, evidence, memories = {}, {}, {}, {}
for module in order:
    path = 'lean/' + module + '.lean'
    assert digest(path) == plan['sourceSha256'][module]
    source_pins[path] = digest(path)
    assert not UNPROVED.search(without_comments((ROOT / path).read_text(encoding='utf8'))), module
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == record['diagnosticLines'] == 0
    assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == source_pins[path]
    if 'projectDependencySha256' in record:
        verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    assert not (ROOT / (WORK + module + '.log')).read_text(encoding='utf8').strip()
    if module not in SHARED:
        successes = []
        for cap in [2048, 3072]:
            memory_path = WORK + module + '-windows-memory-' + str(cap) + '.json'
            if (ROOT / memory_path).exists():
                evidence[memory_path] = digest(memory_path)
                memory = read(memory_path)
                if memory['exitCode'] == 0:
                    successes.append(memory)
        assert len(successes) == 1, module
        memory = memories[module] = successes[0]
        assert memory['peakJobMemoryMiB'] < memory['windowsJobMemoryCapMiB'] + 4
        if memory['windowsJobMemoryCapMiB'] == 3072:
            lower = read(WORK + module + '-windows-memory-2048.json')
            assert lower['exitCode'] != 0 and lower['peakJobMemoryMiB'] >= 2048 - 12
    for suffix in ['.json', '.log']:
        evidence[WORK + module + suffix] = digest(WORK + module + suffix)
assert len(records) - len(SHARED) == 144
names = audit_plan['theoremNames']
assert len(names) == len(set(names)) == 2041
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in audit_plan['modules']) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in names))
audit = read(WORK + AUDIT + '.json')
assert audit['exitCode'] == 0 and audit['sourceStableDuringCompilation']
assert audit['sourceSha256'] == digest(audit_path)
verify({'lean/' + key + '.lean': value for key, value in audit['projectDependencySha256'].items()})
memory_path = WORK + AUDIT + '-windows-memory-3072.json'
query_memory = read(memory_path)
assert query_memory['exitCode'] == 0 and query_memory['windowsJobMemoryCapMiB'] == 3072
assert query_memory['peakJobMemoryMiB'] < 3072 + 4
for path in [WORK + AUDIT + '.json', WORK + AUDIT + '.log', memory_path]:
    evidence[path] = digest(path)
log = (ROOT / (WORK + AUDIT + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
baseline = BASE + 'md4-paper-development/MD4ModificationCore-' + plan['sourceSha256']['MD4ModificationCore'][:12] + '-2048.json'
assert read(baseline)['exitCode'] != 0 and read(baseline)['sourceSha256'] == plan['sourceSha256']['MD4ModificationCore']
assert 'MD4ModificationCore' in order
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT / (BASE + 'md4-paper-development')).iterdir())
        if path.is_file() and any(path.name.startswith(module + '-') for module in [*order, AUDIT])}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
host_receipt = 'docs/benchmarks/md4-host-refinement-audit.json'
host = read(host_receipt)
assert host['passed'] and host['theorems'] == 53
verify(host['sourceSha256'])
retained = [PLAN, AUDIT_PLAN, BASE + 'md4-paper-source-complete.json',
    BASE + 'checkpoint_md4_paper_source.py', BASE + 'run_md4_paper_batch.py',
    BASE + 'run_md4_paper_source.py', BASE + 'run_md4_paper_with_os_cap.py',
    BASE + 'run_md4_paper_finish_source.py', BASE + 'run_md4_paper_finish_with_os_cap.py',
    BASE + 'run_foundational_paper_sources.py',
    'docs/MD4_PAPER_SOURCE_CHECKPOINT.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    componentOnly=True, toolchain=(ROOT / 'lean/lean-toolchain').read_text().strip(), modules=audit_plan['modules'],
    sourceModules=151, freshSourceModules=144, reusedSharedModules=SHARED, rootModules=144,
    theorems=2041, theoremNames=names, sourceSha256={**source_pins, audit_path: digest(audit_path)},
    projectImportGraph=graph, sourceCompilation=records, sourceCheckEvidenceSha256=evidence,
    windowsMemoryEvidence=memories, exactNameQuery=audit, exactNameQueryMemory=query_memory,
    axiomDependencies=axioms, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in order if module not in SHARED), 3),
    exactNameQuerySeconds=audit['seconds'],
    parentReceiptSha256={PARENT: digest(PARENT), host_receipt: digest(host_receipt)},
    reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    exactQueryInitialCapBaselineReuse=dict(failure=baseline, containedImport='MD4ModificationCore',
        sourceSha256=plan['sourceSha256']['MD4ModificationCore'], exactTarget2048AttemptClaimed=False),
    completeW1SourceAndNameCheck=True, correctedPaper124ConditionCollisionProved=False,
    completeR104b4=False, completeR104b=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
    freshCombinedSourceBuild=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    nextExecutionTask='R10.4b.4', nextMathematicalObligation='W2: corrected paper 124-condition implication; W3-W5 work/primary scope acceptance')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', sourceModules=151,
    freshSourceModules=144, exactNames=2041, completeR104b4=False, completeGoal=False)))

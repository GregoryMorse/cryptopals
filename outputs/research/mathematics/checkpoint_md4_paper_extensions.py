"""Check the actual table/guard/selector additions without accepting the open paper gate."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'paper-p1-p15-source/'
PARENT = 'docs/benchmarks/md4-paper-source-checkpoint.json'
TARGET = 'docs/benchmarks/md4-paper-extensions-source-checkpoint.json'
PLAN = BASE + 'md4-paper-extensions-audit-plan.json'
MODULES = ['MD4PaperTable55', 'MD4PaperCorrections55', 'MD4SearchWork55']
AUDIT = 'AuditMD4PaperComplete'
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
parent, plan = read(PARENT), read(PLAN)
assert parent['passed'] and parent['completeW1SourceAndNameCheck'] and not parent['completeGoal']
for field in ['sourceSha256', 'sourceCheckEvidenceSha256', 'developmentEvidenceSha256',
              'retainedEvidenceSha256', 'reservedSourceSha256', 'toolchainConfigurationSha256']:
    verify(parent[field])
names, sources = [], {}
for module in MODULES:
    path = 'lean/' + module + '.lean'
    text = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not UNPROVED.search(text)
    namespace, = NAMESPACE.findall(text)
    names.extend(namespace + '.' + name for name in THEOREM.findall(text))
    sources[path] = digest(path)
assert len(names) == len(set(names)) == 23
assert plan['newModules'] == MODULES and plan['newTheoremNames'] == names
full_names = parent['theoremNames'] + names
assert plan['theoremNames'] == full_names and len(full_names) == len(set(full_names)) == 2064
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in plan['modules']) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in full_names))
sources[audit_path] = digest(audit_path)
order, graph = dependency_order([AUDIT])
assert len(order) == 155 and 'MD4CompleteWork55' not in order and 'SubgroupHost57' not in order
known = parent['sourceSha256'] | sources
prerequisites = {}
for module in order:
    path = 'lean/' + module + '.lean'
    assert path in known and digest(path) == known[path], path
    if module not in [*MODULES, AUDIT]:
        prerequisites[path] = known[path]
records, memories, evidence = {}, {}, {}
for module in [*MODULES, AUDIT]:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == sources['lean/' + module + '.lean']
    verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    if module != AUDIT:
        assert record['diagnosticLines'] == 0
        assert not (ROOT / (WORK + module + '.log')).read_text(encoding='utf8').strip()
    cap = 2048 if module in MODULES[:2] else 3072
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
assert [name for name, _ in found] == full_names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT / (BASE + 'md4-paper-development')).iterdir())
        if path.is_file() and any(path.name.startswith(module + '-') for module in [*MODULES, 'MD4CompleteWork55', AUDIT])}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
retained = [PLAN, BASE + 'checkpoint_md4_paper_extensions.py',
    BASE + 'p19-table6-transcription.json', BASE + 'md4-primary-review-evidence.json',
    BASE + 'drafts/MD4CompleteWork55-full.lean', 'docs/MD4_PAPER_EXTENSIONS_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    componentOnly=True, toolchain=parent['toolchain'], modules=MODULES, theorems=23, theoremNames=names,
    fullJoinedNames=2064, fullJoinedRootModules=147, fullJoinedTheoremNames=full_names,
    sourceSha256=sources, prerequisiteSourceSha256=prerequisites, projectImportGraph=graph,
    sourceCompilation=records, windowsMemoryEvidence=memories, sourceCheckEvidenceSha256=evidence,
    axiomDependencies=axioms, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in MODULES), 3),
    exactNameQuerySeconds=records[AUDIT]['seconds'], parentReceiptSha256={PARENT: digest(PARENT)},
    reservedSourceSha256=parent['reservedSourceSha256'],
    toolchainConfigurationSha256=parent['toolchainConfigurationSha256'],
    initialLargerCapBaselineReuse=parent['exactQueryInitialCapBaselineReuse'],
    literalPrinted122ConditionMappingProved=True, correctedPaper124SpecificationProved=True,
    sourceImpliesCorrectedSpecificationProved=True, correctedPaper124CollisionProved=False,
    englishB2SelectorGuardCounterexampleProved=True, unpricedOverheadThresholdProved=True,
    actualSelectorProjectionAndAllTestEditCapsProved=True, selectorExhaustionCharged=True,
    fullOuterWorkWrapperProved=False, fullOuterWorkDraftOutsideAcceptedRoot=True,
    completeR104b4=False, completeR104b=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
    freshCombinedSourceBuild=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    nextExecutionTask='R10.4b.4', nextMathematicalObligation='W2: corrected 124-condition collision; then complete W3-W5')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', newTheorems=23,
    joinedNames=2064, completeR104b4=False, completeGoal=False)))

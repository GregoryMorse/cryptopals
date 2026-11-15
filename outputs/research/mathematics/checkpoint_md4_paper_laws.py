"""Check explicit conditional MD4 paper laws and finite expected-work transport."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'paper-p1-p15-source/'
PARENTS = ['docs/benchmarks/md4-complete-schedule-source-checkpoint.json',
           'docs/benchmarks/md4-paper-source-checkpoint.json']

TARGET = 'docs/benchmarks/md4-paper-laws-source-checkpoint.json'
MAP = 'docs/MD4_PAPER_LAWS_WORK.md'
PLAN = BASE + 'md4-paper-laws-audit-plan.json'
AUDIT = 'AuditMD4PaperTrialLaws55'
MODULES = ['MD4PaperTrialLaws55']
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
parents = [read(path) for path in PARENTS]
for parent in parents:
    assert parent['passed'] and not parent['completeGoal']
    for field in ['sourceSha256', 'prerequisiteSourceSha256', 'sourceCheckEvidenceSha256',
                  'developmentEvidenceSha256', 'retainedEvidenceSha256', 'reservedSourceSha256',
                  'toolchainConfigurationSha256', 'parentReceiptSha256']:
        verify(parent.get(field, {}))
assert parents[0]['completeW3']
plan = read(PLAN)
assert plan['modules'] == MODULES
sources, names = {}, []
for module in MODULES:
    path = 'lean/' + module + '.lean'
    source = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not UNPROVED.search(source)
    namespace, = NAMESPACE.findall(source)
    names.extend(namespace + '.' + name for name in THEOREM.findall(source))
    sources[path] = digest(path)
assert len(names) == len(set(names)) == 15 and names == plan['theoremNames']
old_names = []
for path in ['docs/benchmarks/md4-paper-extensions-source-checkpoint.json',
             'docs/benchmarks/md4-paper124-source-checkpoint.json',
             'docs/benchmarks/md4-full-work-source-checkpoint.json',
             'docs/benchmarks/md4-step-work-source-checkpoint.json',
             'docs/benchmarks/md4-d5-work-source-checkpoint.json',
             'docs/benchmarks/md4-c5-work-source-checkpoint.json',
             'docs/benchmarks/md4-b5-work-source-checkpoint.json',
             'docs/benchmarks/md4-late-work-source-checkpoint.json',
             'docs/benchmarks/md4-verifier-work-source-checkpoint.json', PARENTS[0]]:
    previous = read(path)
    old_names += previous.get('fullJoinedTheoremNames', previous.get('theoremNames', []))
assert len(old_names) == len(set(old_names)) == 2802 and not set(names).intersection(old_names)
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in MODULES) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in names))
sources[audit_path] = digest(audit_path)
order, graph = dependency_order([AUDIT])
assert order == plan['order'] and len(order) == 11 and 'SubgroupHost57' not in order
known = dict(sources)
for parent in parents:
    for path, expected in (parent['sourceSha256'] | parent.get('prerequisiteSourceSha256', {})).items():
        assert path not in known or known[path] == expected, path
        known[path] = expected
prerequisites = {}
for module in order:
    path = 'lean/' + module + '.lean'
    assert path in known and digest(path) == known[path] == plan['sourceSha256'][path], path
    if module not in [*MODULES, AUDIT]:
        prerequisites[path] = known[path]
assert len(prerequisites) == 9
records, memories, evidence = {}, {}, {}
for module in [*MODULES, AUDIT]:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == sources['lean/' + module + '.lean'] and record['memoryCapMiB'] == 2048
    verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    if module != AUDIT:
        assert record['diagnosticLines'] == 0
        assert not (ROOT / (WORK + module + '.log')).read_text(encoding='utf8').strip()
    cap = 3072
    memory_path = WORK + module + '-windows-memory-' + str(cap) + '.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap + 4
    for path in [WORK + module + '.json', WORK + module + '.log', memory_path]:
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
                   for path in sorted((ROOT / (BASE + 'md4-paper-laws-development')).iterdir()) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
baseline_path = BASE + 'md4-paper-laws-import-baseline.json'
baseline = read(baseline_path)
assert baseline['sameFinalImportHeader'] and baseline['failedImportArtifactExists']
assert baseline['failedImportArtifactBytes'] > 0
verify({baseline['baselineSource']: baseline['baselineSourceSha256']})
header = (ROOT / 'lean/MD4PaperTrialLaws55.lean').read_text(encoding='utf8').split('set_option', 1)[0]
assert sha256(header.encode()).hexdigest() == baseline['importHeaderSha256']
assert (ROOT / baseline['baselineSource']).read_text(encoding='utf8').split('set_option', 1)[0] == header
failed_memory = read(BASE + 'md4-paper-laws-development/MD4PaperTrialLaws55-1a2cd5a0c087-windows-memory-2048.json')
assert failed_memory['exitCode'] != 0 and failed_memory['windowsJobMemoryCapMiB'] == 2048
assert failed_memory['peakJobMemoryMiB'] >= 2048
retained = [MAP, PLAN, baseline_path, BASE + 'checkpoint_md4_paper_laws.py',
            BASE + 'run_md4_paper_laws_source.py', BASE + 'run_md4_paper_laws_with_os_cap.py']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    componentOnly=True, toolchain=parents[0]['toolchain'], modules=MODULES, theorems=15, theoremNames=names,
    sourceSha256=sources, prerequisiteSourceSha256=prerequisites, projectImportGraph=graph,
    sourceCompilation=records, windowsMemoryEvidence=memories, sourceCheckEvidenceSha256=evidence,
    axiomDependencies=axioms, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in MODULES), 3),
    exactNameQuerySeconds=records[AUDIT]['seconds'], parentReceiptSha256={path: digest(path) for path in PARENTS},
    reservedSourceSha256=parents[0]['reservedSourceSha256'],
    toolchainConfigurationSha256=parents[0]['toolchainConfigurationSha256'],
    initialLargerCapBaselineReuse=baseline,
    priorReceiptUnionNames=2802, disjointNewNames=15, checkedReceiptUnionNames=2817,
    freshJoined2817Query=False, freshCombinedSourceBuild=False,
    conditionalPaperLawsProved=True, finiteWeightedTailIdentityProved=True,
    finiteExpectedAdditionalTrialBoundProved=True, expectedAdditionalTrialCap=3,
    conditionalExpectedPaperWorkProved=True, expectedPaperBasePrice=87, pricePerAdditionalTrial=8,
    expectedPaperBasePlusTrialsCap=111, strictThreeHashRequiresOverheadBelow=33,
    wangFailureNumerator=1003, wangFailureDenominator=1024, wangRetryCount=4282,
    naitoFailureNumerator=3, naitoFailureDenominator=4, naitoRetryCount=309,
    naitoInnerCandidateChecks=2**19, probabilityMeasureHypothesesExplicit=True,
    conditionalContractionHypothesesExplicit=True, independenceRequired=False,
    actualMD4SamplingLawProved=False, actualPaperOptimizedAverageProved=False,
    completeW3=True, completeW4=False, completeR104b4=False, completeR104b=False,
    completeA6e2=False, completeMathematics=False, completeGoal=False,
    nativeCodeChanged=False, nativeCodeExecuted=False, nextExecutionTask='R10.4b.4',
    nextMathematicalObligation='W4: finish primary-version/table/example/errata matrix; W5: exact P19-P20 acceptance')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', newTheorems=15,
    conditionalPaperLawsProved=True, completeW4=False, completeR104b4=False, completeGoal=False)))

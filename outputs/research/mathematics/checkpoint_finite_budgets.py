"""Complete R9.4 actual original-entry finite prices checkpoint; no challenge code is imported."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

root = Path.cwd()
work = root / 'outputs/research/mathematics'
compiled = root / 'outputs/research/subgroup57'
sys.path.insert(0, str(root / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES

modules = ['CurveOriginalFinitePrices', 'CurveOriginalSignedInputs', 'CurveCanonicalSeaPrices', 'CurveOriginalFiniteDomains']
audit = 'AuditCurveFiniteBudgetsCheckpoint'
receipt_path = 'docs/benchmarks/curve-counter-finite-budgets-source-checkpoint.json'
prior_path = 'docs/benchmarks/curve-state-input-bounds-source-checkpoint.json'
seed_path = 'outputs/research/mathematics/finite-budgets-seed.json'


def read(path):
    return json.loads((root / path).read_text(encoding='utf-8-sig'))


def digest(path):
    return sha256((root / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


prior = read(prior_path)
assert prior['passed'] and prior['completeR93']
verify(prior['reservedSourceSha256'])
verify(prior['toolchainConfigurationSha256'])
names = []
records = {}
sources = {}
check_pins = {}
memory_failures = []
for module in modules:
    path = 'lean/' + module + '.lean'
    source = (root / path).read_text(encoding='utf8')
    assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M), module
    current_names = re.findall(r'^theorem (\w+)', source, re.M)
    assert current_names, module
    names.extend('Cryptopals.' + module + '.' + name for name in current_names)
    sources[path] = digest(path)
    record_path = 'outputs/research/subgroup57/' + module + '.json'
    records[module] = record = read(record_path)
    assert record['exitCode'] == record['diagnosticLines'] == 0, module
    assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path], module
    for suffix in ['.json', '.log']:
        item = 'outputs/research/subgroup57/' + module + suffix
        check_pins[item] = digest(item)
    if record['memoryCapMiB'] > 2048:
        prefix = 'outputs/research/mathematics/observation-' + module + '-' + sources[path][:12] + '-2048-attempt'
        failure = read(prefix + '.json')
        assert failure['exitCode'] and failure['sourceStableDuringCompilation']
        assert failure['sourceSha256'] == sources[path] and failure['memoryCapMiB'] == 2048
        assert 'lean::memory_exception' in (root / (prefix + '.log')).read_text(encoding='utf8')
        memory_failures.append(dict(record=failure, recordPath=prefix + '.json', logPath=prefix + '.log'))
        for suffix in ['.json', '.log']:
            check_pins[prefix + suffix] = digest(prefix + suffix)
additional_memory_failures = []
for module, record in records.items():
    if record['memoryCapMiB'] <= 3072:
        continue
    prefix = 'outputs/research/mathematics/finite-inputs-' + module + '-' + record['sourceSha256'][:12] + '-3072-attempt'
    failure = read(prefix + '.json')
    assert failure['exitCode'] and failure['sourceStableDuringCompilation'] and failure['memoryCapMiB'] == 3072
    assert failure['sourceSha256'] == record['sourceSha256']
    assert 'excessive memory consumption detected' in (root / (prefix + '.log')).read_text(encoding='utf8')
    additional_memory_failures.append(dict(record=failure, recordPath=prefix + '.json', logPath=prefix + '.log'))
    for suffix in ['.json', '.log']:
        check_pins[prefix + suffix] = digest(prefix + suffix)
assert len(names) == len(set(names))
closure, _ = dependency_order(modules)
assert 'SubgroupHost57' not in closure
closure_paths = {'lean/' + module.replace('.', '/') + '.lean' for module in closure}
known = prior['prerequisiteSourceSha256'] | prior['sourceSha256'] | sources
prior_receipt_pins = {prior_path: digest(prior_path)}
pending_receipts = list(prior.get('priorReceiptSha256', {}).items())
while pending_receipts:
    older_path, older_hash = pending_receipts.pop()
    if older_path in prior_receipt_pins:
        assert prior_receipt_pins[older_path] == older_hash
        continue
    assert digest(older_path) == older_hash, older_path
    prior_receipt_pins[older_path] = older_hash
    older = read(older_path)
    for path, expected in (older.get('prerequisiteSourceSha256', {}) | older.get('sourceSha256', {})).items():
        if path not in closure_paths:
            continue
        assert path not in known or known[path] == expected, path
        known[path] = expected
    pending_receipts.extend(older.get('priorReceiptSha256', {}).items())
prerequisites = {}
for module in closure:
    if module in modules:
        continue
    path = 'lean/' + module.replace('.', '/') + '.lean'
    assert path in known and digest(path) == known[path], path
    prerequisites[path] = known[path]

mode = sys.argv[1]
if mode == 'prepare':
    (root / 'lean' / (audit + '.lean')).write_text(
        '\n'.join('import ' + module for module in modules) + '\n\n' +
        '\n'.join('#print axioms ' + name for name in names) + '\n', encoding='utf8')
    sources['lean/' + audit + '.lean'] = digest('lean/' + audit + '.lean')
    artifacts = {}
    for module in modules:
        path = 'lean/.lake/build/lib/lean/' + module + '.olean'
        for item in [path, path + '.private', path + '.server']:
            if (root / item).is_file():
                artifacts[item] = digest(item)
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                priorReceiptSha256=prior_receipt_pins,
                reservedSourceSha256=prior['reservedSourceSha256'],
                toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
                sourceCheckEvidenceSha256=check_pins, queryRootArtifactSha256=artifacts)
    (root / seed_path).write_text(json.dumps(seed, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(modules), prerequisites=len(prerequisites))))
    sys.exit(0)

assert mode in ('finish', 'verify')
producer_path = 'outputs/research/mathematics/r94-producer-map.json'
producer = read(producer_path)
assert producer['status'] == 'checked: full R9.4 source/name/axiom gate passed'
assert all(item['theorem'] in names for item in producer['publicConsumers'])
assert set(producer['obligationFamilies']) == {'admission', 'selector', 'complete-core', 'signed-height', 'canonical', 'domains'}
for item in producer['obligationFamilies'].values():
    assert all(name in names for name in item['producerTheorems'] + item['actualConsumers'])
    for path in item['reusedSources']:
        assert path in prerequisites and digest(path) == prerequisites[path], path
seed = read(seed_path)
for pins in seed.values():
    verify(pins)
query = read('outputs/research/subgroup57/' + audit + '.json')
assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
assert query['sourceSha256'] == digest('lean/' + audit + '.lean')
log = (compiled / (audit + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {name: sorted(item.strip() for item in body.split(',') if item.strip()) for name, body in found}
assert all(set(items) <= ALLOWED_AXIOMS for items in axioms.values())
query_evidence = {}
for suffix in ['.json', '.log']:
    path = 'outputs/research/subgroup57/' + audit + suffix
    query_evidence[path] = digest(path)
if query['memoryCapMiB'] > 2048:
    prefix = 'outputs/research/mathematics/observation-' + audit + '-' + query['sourceSha256'][:12] + '-2048-attempt'
    failure = read(prefix + '.json')
    assert failure['exitCode'] and failure['sourceStableDuringCompilation']
    assert failure['sourceSha256'] == query['sourceSha256'] and failure['memoryCapMiB'] == 2048
    assert 'lean::memory_exception' in (root / (prefix + '.log')).read_text(encoding='utf8')
    for suffix in ['.json', '.log']:
        query_evidence[prefix + suffix] = digest(prefix + suffix)
if mode == 'verify':
    receipt = read(receipt_path)
    assert receipt['passed'] and receipt['completeOriginalFinitePrices'] and receipt['completeR94'] and not receipt['completeR9']
    assert receipt['sourceSha256'] == seed['sourceSha256'] and receipt['theoremNames'] == names
    assert receipt['sourceCompilation'] == records
    assert receipt['additionalMemoryFailures'] == additional_memory_failures
    assert receipt['queryEvidenceSha256'] == query_evidence
    assert receipt['exactNameAxiomQuery']['compiler'] == query
    assert receipt['parameterProducerMap'] == producer_path
    assert receipt['parameterProducerMapSha256'] == digest(producer_path)
    for item in receipt['developmentChecks'] + receipt['supersededWarningChecks'] + receipt.get('supersededPassingChecks', []) + receipt.get('developmentMemoryFailures', []):
        assert digest(item['recordPath']) == item['recordSha256']
        assert digest(item['logPath']) == item['logSha256']
        assert read(item['recordPath']) == item['record']
    print(json.dumps(dict(verified=True, endpoints=len(names), modules=len(modules), completeOriginalFinitePrices=True, completeR94=True)))
    sys.exit(0)

development = []
for path in sorted(work.glob('finite-inputs-*-development.json')):
    record = json.loads(path.read_text(encoding='utf8'))
    other = path.with_suffix('.log')
    if record['module'] not in [*modules, audit]:
        continue
    assert record['exitCode'] and record['sourceStableDuringCompilation'] and other.is_file()
    development.append(dict(record=record, recordPath=path.relative_to(root).as_posix(),
                            recordSha256=digest(path), logPath=other.relative_to(root).as_posix(), logSha256=digest(other)))
superseded = []
for path in sorted(work.glob('finite-inputs-*-superseded.json')):
    record = json.loads(path.read_text(encoding='utf8'))
    other = path.with_suffix('.log')
    assert record['module'] in modules and record['exitCode'] == record['diagnosticLines'] == 0
    assert record['sourceStableDuringCompilation'] and other.is_file()
    superseded.append(dict(record=record, recordPath=path.relative_to(root).as_posix(),
        recordSha256=digest(path), logPath=other.relative_to(root).as_posix(), logSha256=digest(other)))
development_memory = []
for item in development:
    checked = item['record']
    if checked['memoryCapMiB'] <= 2048:
        continue
    prefix = 'outputs/research/mathematics/observation-' + checked['module'] + '-' + checked['sourceSha256'][:12] + '-2048-attempt'
    failure = read(prefix + '.json')
    assert failure['exitCode'] and failure['memoryCapMiB'] == 2048 and failure['sourceStableDuringCompilation']
    assert failure['sourceSha256'] == checked['sourceSha256']
    assert 'lean::memory_exception' in (root / (prefix + '.log')).read_text(encoding='utf8')
    development_memory.append(dict(record=failure, recordPath=prefix + '.json', recordSha256=digest(prefix + '.json'),
        logPath=prefix + '.log', logSha256=digest(prefix + '.log')))
warnings = []
for path in sorted(work.glob('finite-inputs-*-warning.json')):
    record = json.loads(path.read_text(encoding='utf8'))
    other = path.with_suffix('.log')
    if record['module'] not in modules:
        continue
    assert record['exitCode'] == 0 and record['diagnosticLines'] and record['sourceStableDuringCompilation'] and other.is_file()
    warnings.append(dict(record=record, recordPath=path.relative_to(root).as_posix(),
        recordSha256=digest(path), logPath=other.relative_to(root).as_posix(), logSha256=digest(other)))
for item in warnings + superseded:
    checked = item['record']
    if checked['memoryCapMiB'] <= 2048:
        continue
    prefix = 'outputs/research/mathematics/observation-' + checked['module'] + '-' + checked['sourceSha256'][:12] + '-2048-attempt'
    failure = read(prefix + '.json')
    assert failure['exitCode'] and failure['memoryCapMiB'] == 2048 and failure['sourceStableDuringCompilation']
    assert failure['sourceSha256'] == checked['sourceSha256']
    assert 'lean::memory_exception' in (root / (prefix + '.log')).read_text(encoding='utf8')
    development_memory.append(dict(record=failure, recordPath=prefix + '.json', recordSha256=digest(prefix + '.json'),
        logPath=prefix + '.log', logSha256=digest(prefix + '.log')))
cap_counts = {}
for module, record in records.items():
    count = sum(name.startswith('Cryptopals.' + module + '.') for name in names)
    cap = str(record['memoryCapMiB'])
    cap_counts[cap] = cap_counts.get(cap, 0) + count
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3', theorems=len(names), modules=modules, theoremNames=names,
    sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(), **seed,
    sourceCompilation=records, sourceEndpointsByMemoryCapMiB=cap_counts, queryEvidenceSha256=query_evidence,
    exactNameAxiomQuery=dict(compiler=query, exactNameOrderChecked=True, noOtherDiagnostics=True),
    parameterProducerMap=producer_path, parameterProducerMapSha256=digest(producer_path),
    axiomDependencies=axioms, sourceMemoryFailures=memory_failures, additionalMemoryFailures=additional_memory_failures, developmentChecks=development, developmentMemoryFailures=development_memory, supersededWarningChecks=warnings, supersededPassingChecks=superseded,
    finalRetainedSourceCompilerSeconds=round(sum(record['seconds'] for record in records.values()), 3),
    activeDevelopmentSeconds=None,
    scope='Complete R9.4: actual original classical and SEA entry prices, including original admission/rejection/sampler abort and selector costs; all core fees consumed. Raw signed height is derived from original p,a,b; both canonical specializations retain the same executed curve/report. Explicit entry/selector and selected-generator arithmetic domains; no observed transcript, successful output or free callback determines a price.',
    nativeDomain='Unbounded integer/list-cell arithmetic model for both host schedules. C# entry/selector domains and selected generator parameters/temporaries are proved explicitly. No physical allocator, Python/.NET runtime or arbitrary callback cost is claimed.',
    residualComputedLeaves=['R9.5: complete producer graph and A6e.1 acceptance audit.',
        'R10 complexity/all 43 paper scopes; R11 fresh combined mathematical publication.'],
    nativeEvidencePolicy='No native code changed; prior pinned native receipts reused. No protected sources or global challenge runner imported.',
    completeOriginalFinitePrices=True, completeR94=True, completeR9=False, completeGoal=False,
    remainingExecutionRounds=15, nextExecutionRound='R9.5', registeredInCombinedAudit=False, registeredCombinedEndpoints=8691)
(root / receipt_path).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(passed=True, endpoints=len(names), modules=len(modules), completeOriginalFinitePrices=True, completeR94=True, caps=cap_counts)))

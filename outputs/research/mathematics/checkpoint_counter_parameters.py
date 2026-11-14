"""Complete R9 original-input parameter graph and fresh full-round axiom checkpoint; no challenge code is imported."""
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

round_receipt_paths = [
    'docs/benchmarks/curve-auxiliary-substitution-source-checkpoint.json',
    'docs/benchmarks/curve-generator-input-bounds-source-checkpoint.json',
    'docs/benchmarks/curve-residue-input-bounds-source-checkpoint.json',
    'docs/benchmarks/curve-state-input-bounds-source-checkpoint.json',
    'docs/benchmarks/curve-counter-finite-budgets-source-checkpoint.json',
]
round_receipts = [json.loads((root / path).read_text(encoding='utf8')) for path in round_receipt_paths]
assert all(item['passed'] for item in round_receipts)
modules = [module for receipt in round_receipts for module in receipt['modules']]
assert len(modules) == len(set(modules))
audit = 'AuditCurveParametersCheckpoint'
receipt_path = 'docs/benchmarks/curve-counter-parameters-source-checkpoint.json'
prior_path = round_receipt_paths[-1]
seed_path = 'outputs/research/mathematics/counter-parameters-seed.json'


def read(path):
    return json.loads((root / path).read_text(encoding='utf-8-sig'))


def digest(path):
    return sha256((root / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


prior = read(prior_path)
assert prior['passed'] and prior['completeR94']
verify(prior['reservedSourceSha256'])
verify(prior['toolchainConfigurationSha256'])
for item in round_receipts:
    verify(item['sourceSha256'])
    assert not set(item['sourceSha256']).intersection(prior['reservedSourceSha256'])
round_endpoint_names = [name for item in round_receipts for name in item['theoremNames']]
assert len(round_endpoint_names) == len(set(round_endpoint_names))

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
assert names == round_endpoint_names, 'Round source/endpoint inventory mismatch'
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

native_evidence = {}
r8_native = read('docs/benchmarks/curve-auxiliary-parameters-source-checkpoint.json')['nativeEvidence']
for path, old in r8_native.items():
    assert digest(path) == old['receiptSha256'], path
    native = read(path)
    assert native['passed'], path
    pins = native.get('sourceSha256', {}) | native.get('checkerDependenciesSha256', {})
    verify(pins)
    native_evidence[path] = dict(receiptSha256=digest(path), sourceAndCheckerSha256=pins,
        sourceAndCheckerClosureVerified=True, freshlyRunThisExit=False)

mode = sys.argv[1]
if mode == 'prepare':
    (root / 'lean' / (audit + '.lean')).write_text(
        '\n'.join('import ' + module for module in modules) + '\n\n' +
        '\n'.join('#print axioms ' + name for name in names) + '\n', encoding='utf8')
    sources['lean/' + audit + '.lean'] = digest('lean/' + audit + '.lean')
    for item in round_receipts:
        assert item['passed']
        verify(item['sourceSha256'])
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
producer_path = 'outputs/research/mathematics/r95-parameter-graph.json'
producer = read(producer_path)
assert producer['status'] == 'checked: full R9 parameter graph/source/name/axiom gate passed'
assert all(item['theorem'] in names for item in producer['publicConsumers'])
assert set(producer['obligationFamilies']) == {'admission', 'selector', 'complete-core', 'signed-height', 'canonical', 'domains'}
assert {row['receipt'] for row in producer['completedSubstitutions']} == set(round_receipt_paths)
for row in producer['completedSubstitutions']:
    assert row['receiptSha256'] == digest(row['receipt'])
assert producer['originalEntryEndpointNames'] == [item['theorem'] for item in read(prior['parameterProducerMap'])['publicConsumers']]
for row in producer['stageContracts']:
    assert row['producer'] in names and all(name in names for name in row['consumers'])
for row in producer['publicPriceDefinitions']:
    source = (root / row['source']).read_text(encoding='utf8')
    found = re.search(r'^(?:noncomputable )?def ' + row['definition'] + r'\b.*?(?=^theorem |^omit |^variable |^attribute |^end |^def |^noncomputable def |\Z)', source, re.M | re.S)
    assert found and found.group().split(':=', 1)[0].strip() == row['header']
    assert not re.search(r'\b(?:tables|selected|accepted|report|result|fieldPredicateWork)\b', found.group())

for item in producer['obligationFamilies'].values():
    assert all(name in names for name in item['producerTheorems'] + item['actualConsumers'])
    for path in item['reusedSources']:
        assert path in (prerequisites | sources) and digest(path) == (prerequisites | sources)[path], path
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
    assert receipt['passed'] and receipt['completeOriginalParameters'] and receipt['completeR95'] and receipt['completeR9'] and receipt['completeA6e1']
    assert receipt['sourceSha256'] == seed['sourceSha256'] and receipt['theoremNames'] == names
    assert receipt['sourceCompilation'] == records
    assert receipt['nativeEvidence'] == native_evidence
    assert receipt['additionalMemoryFailures'] == additional_memory_failures
    assert receipt['queryEvidenceSha256'] == query_evidence
    assert receipt['exactNameAxiomQuery']['compiler'] == query
    assert receipt['parameterProducerMap'] == producer_path
    assert receipt['parameterProducerMapSha256'] == digest(producer_path)
    for item in receipt['developmentChecks'] + receipt['supersededWarningChecks'] + receipt.get('supersededPassingChecks', []) + receipt.get('developmentMemoryFailures', []):
        assert digest(item['recordPath']) == item['recordSha256']
        assert digest(item['logPath']) == item['logSha256']
        assert read(item['recordPath']) == item['record']
    print(json.dumps(dict(verified=True, endpoints=len(names), modules=len(modules), completeOriginalParameters=True, completeR95=True)))
    sys.exit(0)

development = []
for path in sorted(work.glob('parameter-exit-*-development.json')):
    record = json.loads(path.read_text(encoding='utf8'))
    other = path.with_suffix('.log')
    if record['module'] not in [*modules, audit]:
        continue
    assert record['exitCode'] and record['sourceStableDuringCompilation'] and other.is_file()
    development.append(dict(record=record, recordPath=path.relative_to(root).as_posix(),
                            recordSha256=digest(path), logPath=other.relative_to(root).as_posix(), logSha256=digest(other)))
superseded = []
for path in sorted(work.glob('parameter-exit-*-superseded.json')):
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
for path in sorted(work.glob('parameter-exit-*-warning.json')):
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
    scope='Complete R9 / A6e.1 on the stated mathematical domain: every original-input selector/generator/per-auxiliary/global-state/core/entry parameter is substituted. Both actual original-entry cardinality results have general-signed and proved canonical finite arithmetic prices, all rejected fast/exact work included. Full non-overlapping R9 endpoint set has a fresh literal-name standard-axiom audit. Prior source checks are reused by exact hash; this is not the R11 fresh combined source build.',
    nativeDomain='Both unbounded mathematical integer/list-cell source schedules. Original C# entry/selector and selected generator counter/parameter domains are explicitly proved; physical allocation/runtime/ABI and arbitrary callback behavior are not inferred.',
    residualComputedLeaves=['No unconsumed mathematical parameter leaf remains in either original-entry finite price on its stated domain.',
        'A6e.2 remains open: supported asymptotics, all required paper scopes, probability composition and errata.',
        'R11 fresh combined mathematical source build/publication and delegated whole-challenge composition remain open.'],
    nativeEvidence=native_evidence,
    nativeEvidencePolicy='No native code changed; prior pinned native receipts reused. No protected sources or global challenge runner imported.',
    completeOriginalParameters=True, completeR95=True, completeR9=True, completeA6e1=True, completeA6e2=False, completeGoal=False,
    remainingExecutionRounds=14, nextExecutionRound='R10.1', registeredInCombinedAudit=False, registeredCombinedEndpoints=8691)
(root / receipt_path).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(passed=True, endpoints=len(names), modules=len(modules), completeOriginalParameters=True, completeR95=True, caps=cap_counts)))

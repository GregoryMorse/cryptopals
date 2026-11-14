"""R9.2a exact-source/name checkpoint; no challenge code is imported."""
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

modules = ['CurveGeneratorLayoutBounds', 'CurveGeneratorSeedBounds', 'CurveGeneratorSeriesPrices', 'CurveGeneratorPreparationPrices', 'CurveGeneratorPowerSumPrices', 'CurveGeneratorDivisionPrices', 'CurveGeneratorNewtonBounds', 'CurveGeneratorNewtonPrices', 'CurveGeneratorExtractionPrices', 'CurveGeneratorCoreInputs', 'CurveGeneratorCorePrices', 'CurveGeneratorOriginalBounds', 'CurveGeneratorReachedBounds', 'CurveGeneratorNativeInputs', 'CurveGeneratorGeneratedJoin']
audit = 'AuditCurveGeneratorInputBoundsCheckpoint'
receipt_path = 'docs/benchmarks/curve-generator-input-bounds-source-checkpoint.json'
prior_path = 'docs/benchmarks/curve-auxiliary-substitution-source-checkpoint.json'
seed_path = 'outputs/research/mathematics/generator-input-bounds-seed.json'


def read(path):
    return json.loads((root / path).read_text(encoding='utf-8-sig'))


def digest(path):
    return sha256((root / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


prior = read(prior_path)
assert prior['passed'] and prior['completeR91']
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
assert len(names) == len(set(names))
closure, _ = dependency_order(modules)
assert 'SubgroupHost57' not in closure
known = prior['prerequisiteSourceSha256'] | prior['sourceSha256'] | sources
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
                priorReceiptSha256={prior_path: digest(prior_path)},
                reservedSourceSha256=prior['reservedSourceSha256'],
                toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
                sourceCheckEvidenceSha256=check_pins, queryRootArtifactSha256=artifacts)
    (root / seed_path).write_text(json.dumps(seed, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(modules), prerequisites=len(prerequisites))))
    sys.exit(0)

assert mode in ('finish', 'verify')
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
    assert receipt['passed'] and receipt['completeR92a'] and not receipt['completeR9']
    assert receipt['sourceSha256'] == seed['sourceSha256'] and receipt['theoremNames'] == names
    assert receipt['sourceCompilation'] == records
    assert receipt['queryEvidenceSha256'] == query_evidence
    assert receipt['exactNameAxiomQuery']['compiler'] == query
    for item in receipt['developmentChecks'] + receipt['supersededWarningChecks']:
        assert digest(item['recordPath']) == item['recordSha256']
        assert digest(item['logPath']) == item['logSha256']
        assert read(item['recordPath']) == item['record']
    print(json.dumps(dict(verified=True, endpoints=len(names), modules=len(modules), completeR92a=True)))
    sys.exit(0)

development = []
for path in sorted(work.glob('generator-*-development.json')):
    record = json.loads(path.read_text(encoding='utf8'))
    other = path.with_suffix('.log')
    assert record['exitCode'] and record['sourceStableDuringCompilation'] and other.is_file()
    development.append(dict(record=record, recordPath=path.relative_to(root).as_posix(),
                            recordSha256=digest(path), logPath=other.relative_to(root).as_posix(), logSha256=digest(other)))
superseded = []
for path in sorted(work.glob('generator-*-superseded-warning.json')):
    record = json.loads(path.read_text(encoding='utf8'))
    other = path.with_suffix('.log')
    assert record['exitCode'] == 0 and record['diagnosticLines'] and record['sourceStableDuringCompilation'] and other.is_file()
    superseded.append(dict(record=record, recordPath=path.relative_to(root).as_posix(),
                           recordSha256=digest(path), logPath=other.relative_to(root).as_posix(), logSha256=digest(other)))
cap_counts = {}
for module, record in records.items():
    count = sum(name.startswith('Cryptopals.' + module + '.') for name in names)
    cap = str(record['memoryCapMiB'])
    cap_counts[cap] = cap_counts.get(cap, 0) + count
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
               toolchain='leanprover/lean4:v4.35.0-rc3', theorems=len(names), modules=modules, theoremNames=names,
               sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(), **seed,
               sourceCompilation=records, sourceEndpointsByMemoryCapMiB=cap_counts,
               queryEvidenceSha256=query_evidence,
               exactNameAxiomQuery=dict(compiler=query, exactNameOrderChecked=True, noOtherDiagnostics=True),
               axiomDependencies=axioms, sourceMemoryFailures=memory_failures, developmentChecks=development, supersededWarningChecks=superseded,
               finalRetainedSourceCompilerSeconds=round(sum(record['seconds'] for record in records.values()), 3),
               activeDevelopmentSeconds=None,
               scope='Original-field/level/verification precision, degrees, binary/sequential seeds, all weighted/raw Newton/extraction heights and every complete generator phase price; original public entry and actual selected-controller joins for both hosts, coefficient contexts and Newton orders.',
               residualComputedLeaves=['R9.2b: kernel/root/ODE/quotient/Frobenius/sign/retry and complete per-auxiliary residue/attempt prices; consume the checked uniform generator price.',
                                      'R9.3: retained global cache/state/table/CRT heights and lifetime accounting.',
                                      'R9.4-5: substitute all remaining leaves in both complete original-input prices and close A6e.1.'],
               nativeDomain='CurveGeneratorNativeInputs.original_domain derives signed-word/allocation safety from the original generator ell/verification expanded-precision inequality. The checked padded_cutoff_not_32bit theorem shows why the global padded cutoff cannot itself prove C# 32-bit allocation safety. Sharper actual-level/native-domain reconciliation remains R9.2b-4.',
               nativeEvidencePolicy='No native code changed. Reuse complete R8 pinned native receipts; no protected code or global challenge runner imported.',
               completeR92a=True, completeR9=False, completeGoal=False,
               remainingExecutionRounds=18, nextExecutionRound='R9.2b',
               registeredInCombinedAudit=False, registeredCombinedEndpoints=8691)
(root / receipt_path).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(passed=True, endpoints=len(names), modules=len(modules), completeR92a=True, caps=cap_counts)))

"""Check the source/score/certificate composition; outstanding admissions stay explicit."""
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
RECEIPT = 'docs/benchmarks/compression-recovery-component-source-checkpoint.json'
SEED = WORK + 'compression-recovery-seed.json'
AUDIT = 'AuditCompressionRecoveryComponent'
MODULES = ['CompressionRequestProfiles', 'CompressionConcreteScores', 'CompressionUniqueRecovery',
           'CompressionConcreteRecovery', *['CompressionSuffixAdmission' + str(i).zfill(2) for i in range(2, 5)]]
PRIOR = ['docs/benchmarks/compression-suffix-source-checkpoint.json',
         'docs/benchmarks/compression-beam-component-source-checkpoint.json',
         'docs/benchmarks/lzss-program-source-checkpoint.json']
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


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


mode = sys.argv[1]
assert mode in ('prepare', 'finish', 'verify')
old = [read(path) for path in PRIOR]
known = {}
for receipt in old:
    assert receipt['passed'] and not receipt['completeGoal']
    known.update(receipt['sourceSha256'] | receipt['prerequisiteSourceSha256'])
verify(known)
reserved = old[0]['reservedSourceSha256']
configuration = old[0]['toolchainConfigurationSha256']
verify(reserved)
verify(configuration)
names, sources, records, budgets, evidence = [], {}, {}, {}, {}
for module in MODULES:
    path = 'lean/' + module + '.lean'
    text = (ROOT / path).read_text(encoding='utf8')
    assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', text, re.M), path
    namespace, = re.findall(r'^namespace (\S+)', text, re.M)
    names.extend(namespace + '.' + name for name in re.findall(r'^theorem (\w+)', text, re.M))
    sources[path] = digest(path)
    source = records[module] = read(CHECKS + module + '.json')
    assert source['exitCode'] == source['diagnosticLines'] == 0 and source['sourceStableDuringCompilation']
    assert source['sourceSha256'] == sources[path] and source['memoryCapMiB'] == 2048
    verify({'lean/' + name + '.lean': value for name, value in source['projectDependencySha256'].items()})
    for suffix in ('.json', '.log'):
        evidence[CHECKS + module + suffix] = digest(CHECKS + module + suffix)
    suffix = '-windows-memory-3072.json' if module in ('CompressionConcreteScores', 'CompressionUniqueRecovery', 'CompressionConcreteRecovery') else '-windows-memory.json'
    path = CHECKS + module + suffix
    budget = budgets[module] = read(path)
    expected = 3072 if '3072' in suffix else 2048
    assert budget['exitCode'] == 0 and budget['windowsJobMemoryCapMiB'] == expected
    assert budget['peakJobMemoryMiB'] < expected + 4
    evidence[path] = digest(path)
assert len(names) == len(set(names)) == 30
audit_path = 'lean/' + AUDIT + '.lean'
audit = ''.join('import ' + module + '\n' for module in MODULES) + '\n'
audit += ''.join('#print axioms ' + name + '\n' for name in names)
if mode == 'prepare':
    (ROOT / audit_path).write_text(audit, encoding='utf8')
else:
    assert (ROOT / audit_path).read_text(encoding='utf8') == audit
sources[audit_path] = digest(audit_path)
closure, graph = dependency_order(MODULES)
assert 'SubgroupHost57' not in closure
prerequisites = {}
for module in closure:
    if module not in MODULES:
        path = 'lean/' + module + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
helpers = [WORK + name for name in ['checkpoint_compression_recovery.py', 'run_compression_recovery_source.py',
    'run_compression_with_os_cap.py', 'run_compression_admissions_local.py']]
prepared = {path: digest(path) for path in ['lean/CompressionSuffixAdmissionAll.lean', 'lean/CompressionFinalRecovery.lean']}
seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    sourceCheckEvidenceSha256=evidence, retainedHelperSha256={path: digest(path) for path in helpers},
    preparedUncheckedSourceSha256=prepared, reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration, priorReceiptSha256={path: digest(path) for path in PRIOR})
if mode == 'prepare':
    write(SEED, seed)
    print(json.dumps(dict(prepared=True, names=len(names), modules=len(MODULES), prerequisites=len(prerequisites))))
    sys.exit(0)
assert read(SEED) == seed
query = read(CHECKS + AUDIT + '.json')
assert query['exitCode'] == 0 and query['memoryCapMiB'] == 2048 and query['sourceStableDuringCompilation']
assert query['sourceSha256'] == sources[audit_path]
verify({'lean/' + name + '.lean': value for name, value in query['projectDependencySha256'].items()})
query_budget = read(CHECKS + AUDIT + '-windows-memory-3072.json')
assert query_budget['exitCode'] == 0 and query_budget['windowsJobMemoryCapMiB'] == 3072
log = (ROOT / (CHECKS + AUDIT + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT / WORK / 'compression-recovery-development').glob('*')) if path.is_file()}
else:
    development = read(RECEIPT)['developmentEvidenceSha256']
verify(development)
times = [records['CompressionSuffixAdmission' + str(i).zfill(2)]['seconds'] for i in range(2, 5)]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3', modules=MODULES,
    theorems=len(names), theoremNames=names, **seed, sourceCompilation=records,
    windowsMemoryEvidence=budgets, developmentEvidenceSha256=development,
    sourceCompilerSeconds=round(sum(record['seconds'] for record in records.values()), 3),
    exactNameAxiomQuery=query, exactNameQueryMemory=query_budget, axiomDependencies=axioms,
    queryEvidenceSha256={CHECKS + AUDIT + suffix: digest(CHECKS + AUDIT + suffix)
                        for suffix in ('.json', '.log', '-windows-memory-3072.json')},
    projectImportGraph=graph, freshComponentSourceChecks=True, freshCombinedExactNameQuery=True,
    freshCombinedSourceBuild=False, actualProfileTransportProved=True, fullScoreSeparationProvedUnderFiniteAdmission=True,
    explicitFullCertificateConstructed=True, everyPrefixProvedUnderFiniteAdmission=True,
    bothLengthChannelsRecoverUnderFiniteAdmission=True, cachedProfileValuesUsedAsProofPremises=False,
    remainingPremise='AllSuffixesAdmitted: exact structural checker acceptance for 44 depths x 65 alignments.',
    suffixStagesChecked=[1,2,3,4], suffixStagesRemaining=list(range(5,45)),
    admissionTimingReview=dict(measuredFurtherStages=[2,3,4], seconds=times,
        averageSeconds=round(sum(times)/3,3), remainingStages=40,
        equalCostRemainingProjectionSeconds=round(sum(times)/3*40,3), projectionIsUpperBound=False),
    nativeCodeChanged=False, nativeCodeExecuted=False, completeR104a2=False, completeR104a=False,
    completeA6e2=False, completeMathematics=False, completeGoal=False,
    next='Run the fixed remaining 40-stage sweep, compile admission aggregation/final corollaries, then pass the complete round gate.',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode == 'finish':
    write(RECEIPT, receipt)
else:
    old = read(RECEIPT)
    for key in ('recordedAtUtc','sourceCheckpointCommit'):
        receipt[key] = old[key]
    assert old == receipt
print(json.dumps(dict(passed=True, verified=mode=='verify', names=len(names), modules=len(MODULES),
    prerequisites=len(prerequisites), sourceCompilerSeconds=receipt['sourceCompilerSeconds'],
    querySeconds=query['seconds'], checkedSuffixStages=4, remainingSuffixStages=40, completeR104a2=False)))

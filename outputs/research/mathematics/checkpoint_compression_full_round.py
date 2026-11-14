"""Prepare/accept the complete actual-compressor beam round, never partial admission."""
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
RECEIPT = 'docs/benchmarks/compression-beam-source-checkpoint.json'
PLAN = WORK + 'compression-full-round-plan.json'
AUDIT = 'AuditCompressionFullRound'
PRIOR = ['docs/benchmarks/compression-beam-component-source-checkpoint.json',
         'docs/benchmarks/compression-suffix-source-checkpoint.json',
         'docs/benchmarks/compression-recovery-component-source-checkpoint.json']
sys.path.insert(0,str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path,value in pins.items():
        assert digest(path) == value,path


def write(path,value):
    (ROOT / path).write_text(json.dumps(value,indent=2)+'\n',encoding='utf8')


mode = sys.argv[1]
assert mode in ('prepare','finish','verify')
prior = [read(path) for path in PRIOR]
known = {}
modules = []
for receipt in prior:
    assert receipt['passed'] and not receipt['completeGoal']
    known.update(receipt['sourceSha256'] | receipt['prerequisiteSourceSha256'])
    modules.extend(receipt['modules'])
verify(known)
reserved = prior[-1]['reservedSourceSha256']
configuration = prior[-1]['toolchainConfigurationSha256']
verify(reserved)
verify(configuration)
modules += ['CompressionSuffixAdmission'+str(depth).zfill(2) for depth in range(5,45)]
modules += ['CompressionSuffixAdmissionAll','CompressionFinalRecovery']
assert len(modules) == len(set(modules)) == 134
names,sources = [],{}
for module in modules:
    path = 'lean/'+module+'.lean'
    text = (ROOT / path).read_text(encoding='utf8')
    assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b',text,re.M),path
    namespace, = re.findall(r'^namespace (\S+)',text,re.M)
    names += [namespace+'.'+name for name in re.findall(r'^theorem (\w+)',text,re.M)]
    sources[path] = digest(path)
assert len(names) == len(set(names)) == 267
assert 'Cryptopals.CompressionFinalRecovery.both_length_channels_recover' in names
assert 'Cryptopals.CompressionFinalRecovery.complete_certificate_accepted' in names
assert 'Cryptopals.CompressionFinalRecovery.wrong_or_none_impossible' in names
audit_path = 'lean/'+AUDIT+'.lean'
audit = ''.join('import '+module+'\n' for module in modules)+'\n'
audit += ''.join('#print axioms '+name+'\n' for name in names)
if mode == 'prepare':
    (ROOT / audit_path).write_text(audit,encoding='utf8')
else:
    assert (ROOT / audit_path).read_text(encoding='utf8') == audit
sources[audit_path] = digest(audit_path)
order,graph = dependency_order(modules)
assert 'SubgroupHost57' not in order
prerequisites = {}
for module in order:
    if module not in modules:
        path = 'lean/'+module+'.lean'
        assert path in known and known[path] == digest(path),path
        prerequisites[path] = known[path]
plan = dict(preparedOnly=True,completeR104a2=False,modules=modules,theoremNames=names,
    sourceSha256=sources,prerequisiteSourceSha256=prerequisites,projectImportGraph=graph,
    priorReceiptSha256={path:digest(path) for path in PRIOR},reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration)
if mode == 'prepare':
    write(PLAN,plan)
    print(json.dumps(dict(prepared=True,modules=134,theorems=267,prerequisites=len(prerequisites),completeR104a2=False)))
    sys.exit(0)
assert read(PLAN) == plan
sweep = read(WORK+'compression-admissions-local-complete.json')
assert sweep['passed'] and sweep['suffixStages'] == 44 and sweep['alignmentConditions'] == 2860
assert sweep['kernelStructuralChecks'] and not sweep['cachedOutputLengthsAssumed']
verify({'lean/'+name+'.lean':value for name,value in sweep['sourceSha256'].items()})
records,budgets,evidence = {},{},{ }
for module in modules:
    record = records[module] = read(CHECKS+module+'.json')
    assert record['exitCode'] == record['diagnosticLines'] == 0
    assert record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
    assert record['sourceSha256'] == sources['lean/'+module+'.lean'],module
    verify({'lean/'+name+'.lean':value for name,value in record['projectDependencySha256'].items()})
    for suffix in ('.json','.log'):
        evidence[CHECKS+module+suffix] = digest(CHECKS+module+suffix)
    # Earlier component records truthfully predate the OS wrapper. Later
    # sources must retain an actual successful OS-budget record.
    memory_paths = [CHECKS+module+suffix for suffix in
        ('-windows-memory.json','-windows-memory-2048.json','-windows-memory-3072.json')]
    successful = [path for path in memory_paths if (ROOT/path).exists() and read(path)['exitCode'] == 0]
    if successful:
        path = min(successful,key=lambda p:read(p)['windowsJobMemoryCapMiB'])
        budget = budgets[module] = read(path)
        assert budget['windowsJobMemoryCapMiB'] in (2048,3072)
        assert budget['peakJobMemoryMiB'] < budget['windowsJobMemoryCapMiB']+4
        evidence[path] = digest(path)
    else:
        assert module in prior[0]['modules'] or module in ('CompressionPrefixBarrier','CompressionSuffixLayout','CompressionHeaderProbe'),module
query = read(CHECKS+AUDIT+'.json')
assert query['exitCode'] == 0 and query['sourceStableDuringCompilation'] and query['memoryCapMiB'] == 2048
assert query['sourceSha256'] == sources[audit_path]
verify({'lean/'+name+'.lean':value for name,value in query['projectDependencySha256'].items()})
memory_candidates = [CHECKS+AUDIT+suffix for suffix in ('-windows-memory-2048.json','-windows-memory-3072.json')]
passed_memory = [path for path in memory_candidates if (ROOT/path).exists() and read(path)['exitCode'] == 0]
assert len(passed_memory) == 1
query_budget = read(passed_memory[0])
assert query_budget['windowsJobMemoryCapMiB'] in (2048,3072)
assert query_budget['peakJobMemoryMiB'] < query_budget['windowsJobMemoryCapMiB']+4
log = (ROOT/(CHECKS+AUDIT+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == names and not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name,raw in found:
    dependencies = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*',raw))
    assert dependencies <= ALLOWED_AXIOMS,(name,dependencies)
    axioms[name] = sorted(dependencies)
helpers = [WORK+name for name in ['checkpoint_compression_full_round.py','run_compression_admissions_local.py',
    'run_compression_with_os_cap.py','run_compression_recovery_source.py']]
retained = [*helpers,PLAN,WORK+'compression-admissions-local-complete.json']
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix():digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT/WORK/'compression-recovery-development').glob('*')) if path.is_file()}
else:
    development = read(RECEIPT)['developmentEvidenceSha256']
verify(development)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3',modules=modules,theorems=267,theoremNames=names,
    sourceSha256=sources,prerequisiteSourceSha256=prerequisites,projectImportGraph=graph,
    sourceCompilation=records,sourceCheckEvidenceSha256=evidence,windowsMemoryEvidence=budgets,
    sourceCompilerSeconds=round(sum(r['seconds'] for r in records.values()),3),
    exactNameAxiomQuery=query,exactNameQueryMemory=query_budget,axiomDependencies=axioms,
    queryEvidenceSha256={path:digest(path) for path in [CHECKS+AUDIT+'.json',CHECKS+AUDIT+'.log',passed_memory[0]]},
    retainedEvidenceSha256={path:digest(path) for path in retained},developmentEvidenceSha256=development,
    priorReceiptSha256=plan['priorReceiptSha256'],reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration,freshCombinedExactNameQuery=True,
    exactHashComponentSourceChecksReused=True,freshCombinedSourceBuild=False,
    actualManualCompressorProfile=True,allSuffixAdmissionsKernelChecked=True,suffixStages=44,
    alignmentConditions=2860,completeScoreAndOrderedCapEight=True,explicitFullCertificateAccepted=True,
    everyPrefixAndBothChannelsRecover=True,remainingScoreOrSurvivalPremise=False,
    cachedOutputLengthsUsedAsProofPremises=False,deterministicWrongOrNoneEventEmptyOnCertifiedDomain=True,
    genericAmbiguityAndRejectionRetained=True,nativeTieOrderingHandoffStillRequired=True,
    nativeCodeChanged=False,nativeCodeExecuted=False,completeR104a2=True,completeR104a=False,
    completeA6e2=False,completeMathematics=False,completeGoal=False,
    next='Complete the P1-P15 paper manifest, reusing the checked MT observation repair.',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode == 'finish':
    write(RECEIPT,receipt)
else:
    saved = read(RECEIPT)
    for key in ('recordedAtUtc','sourceCheckpointCommit'):
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',theorems=267,modules=134,
    sourceCompilerSeconds=receipt['sourceCompilerSeconds'],querySeconds=query['seconds'],completeR104a2=True,completeGoal=False)))

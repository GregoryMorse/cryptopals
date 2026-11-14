"""Check the actual manual integer-Newton algorithm and its two cube compositions."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/'
CHECKS = WORK+'paper-p1-p15-source/'
RECEIPT = 'docs/benchmarks/integer-newton-source-checkpoint.json'
PRIOR = 'docs/benchmarks/foundational-paper-source-checkpoint.json'
MODULES = ['IntegerNewtonRoot','IntegerNewtonBroadcast','SignatureCubeConstruction']
AUDIT = 'AuditIntegerNewtonRoot'
sys.path.insert(0,str(ROOT/'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path,expected in pins.items():
        assert digest(path) == expected,path


mode = sys.argv[1]
assert mode in ('finish','verify')
prior = read(PRIOR)
assert prior['passed'] and not prior['completeGoal']
verify(prior['reservedSourceSha256'])
verify(prior['toolchainConfigurationSha256'])
names,sources,records,budgets,evidence = [],{},{},{},{}
for module in MODULES:
    path = 'lean/'+module+'.lean'
    source = (ROOT/path).read_text(encoding='utf8')
    assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b',source,re.M),path
    namespace, = re.findall(r'^namespace (\S+)',source,re.M)
    names += [namespace+'.'+name for name in re.findall(r'^theorem (\w+)',source,re.M)]
    sources[path] = digest(path)
assert len(names) == len(set(names)) == 19
audit_path = 'lean/'+AUDIT+'.lean'
audit = ''.join('import '+module+'\n' for module in MODULES)+'\n'
audit += ''.join('#print axioms '+name+'\n' for name in names)
assert (ROOT/audit_path).read_text(encoding='utf8') == audit
sources[audit_path] = digest(audit_path)
order,graph = dependency_order(MODULES)
assert 'SubgroupHost57' not in order
prerequisites = {}
for module in order:
    if module not in MODULES:
        path = 'lean/'+module+'.lean'
        assert prior['sourceSha256'][path] == digest(path),path
        prerequisites[path] = digest(path)
for module in MODULES+[AUDIT]:
    record = records[module] = read(CHECKS+module+'.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
    assert record['sourceSha256'] == sources['lean/'+module+'.lean']
    if module != AUDIT:
        assert record['diagnosticLines'] == 0
    verify({'lean/'+name+'.lean':value for name,value in record['projectDependencySha256'].items()})
    for suffix in ('.json','.log','-windows-memory-3072.json'):
        evidence[CHECKS+module+suffix] = digest(CHECKS+module+suffix)
    budget = budgets[module] = read(CHECKS+module+'-windows-memory-3072.json')
    assert budget['exitCode'] == 0 and budget['windowsJobMemoryCapMiB'] == 3072
    assert budget['peakJobMemoryMiB'] < 3076
log = (ROOT/(CHECKS+AUDIT+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == names and not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name,raw in found:
    used = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*',raw))
    assert used <= ALLOWED_AXIOMS,(name,used)
    axioms[name] = sorted(used)
helpers = [WORK+name for name in ['checkpoint_integer_newton.py','run_integer_newton_source.py','run_integer_newton_with_os_cap.py']]
if mode == 'finish':
    development = {p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
        for p in sorted((ROOT/WORK/'integer-newton-development').glob('*')) if p.is_file()}
else:
    development = read(RECEIPT)['developmentEvidenceSha256']
verify(development)
mathematical_sources = ['lean/.lake/packages/mathlib/Mathlib/Analysis/SpecialFunctions/Pow/NthRootLemmas.lean',
    'lean/.lake/packages/mathlib/Mathlib/Algebra/Order/Ring/Pow.lean']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,componentOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3',modules=MODULES,theorems=19,theoremNames=names,
    sourceSha256=sources,prerequisiteSourceSha256=prerequisites,sourceCompilation={name:records[name] for name in MODULES},
    projectImportGraph=graph,sourceCheckEvidenceSha256=evidence,windowsMemoryEvidence=budgets,
    sourceCompilerSeconds=round(sum(records[name]['seconds'] for name in MODULES),3),
    exactNameAxiomQuery=records[AUDIT],axiomDependencies=axioms,
    mathematicalLibrarySourceSha256={path:digest(path) for path in mathematical_sources},
    retainedHelperSha256={path:digest(path) for path in helpers},developmentEvidenceSha256=development,
    reservedSourceSha256=prior['reservedSourceSha256'],toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
    priorReceiptSha256={PRIOR:digest(PRIOR)},allNonnegativeInputsAndPositiveDegrees=True,
    actualIntegerNewtonRecurrence=True,allSourceGuardBranches=True,terminationAndFloorCorrectness=True,
    negativeInputAndNonpositiveDegreeRejection=True,genericCeilingBoundsAndUniqueness=True,
    generalBroadcastComposition=True,concreteCubeConstructedByAlgorithm=True,
    optimalNewtonRateClaimed=False,practicalRuntimeBoundClaimed=False,
    repairsExistingPaperIds=['P10','P11'],repairsExistingWorkUnit='R10.4a.2',
    repairComplete=True,additionalRemainingRounds=0,nativeCodeChanged=False,nativeCodeExecuted=False,
    freshCombinedSourceBuild=False,completeR104a=False,completeR104a2=False,
    completeMathematics=False,completeGoal=False,
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode == 'finish':
    (ROOT/RECEIPT).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved = read(RECEIPT)
    for key in ('recordedAtUtc','sourceCheckpointCommit'):
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',theorems=19,modules=3,prerequisites=len(prerequisites),
    sourceCompilerSeconds=receipt['sourceCompilerSeconds'],querySeconds=records[AUDIT]['seconds'],
    internalLeanCapMiB=2048,windowsJobCapMiB=3072,completePaperAudit=False)))

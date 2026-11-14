"""Accept the finite-search/work/probability component without closing P16-P18."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[3]
WORK='outputs/research/mathematics/'
CHECKS=WORK+'paper-p1-p15-source/'
TARGET='docs/benchmarks/collision-search-source-checkpoint.json'
MODULES=['FiniteCollisionSearch','FiniteCrossSearch','CollisionSearchSchedule',
         'CollisionConstructionCosts','CollisionSearchProbability']
AUDIT='AuditCollisionSearch'
sys.path.insert(0,str(ROOT/'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS,DEPENDENCIES


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path,value in pins.items():
        assert digest(path)==value,path


mode=sys.argv[1]
assert mode in ('finish','verify')
parent_path='docs/benchmarks/paper-scope-p1-p15.json'
parent=read(parent_path)
assert parent['passed'] and parent['completeR104a'] and not parent['completeGoal']
reserved=parent['reservedSourceSha256']
configuration=parent['toolchainConfigurationSha256']
verify(reserved)
verify(configuration)
order,graph=dependency_order(MODULES)
assert set(order)==set(MODULES) and len(order)==5
names,sources,records,memories,evidence=[],{},{},{},{}
for module in MODULES:
    path='lean/'+module+'.lean'
    source=(ROOT/path).read_text(encoding='utf8')
    assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b',source,re.M)
    namespace,=re.findall(r'^namespace (\S+)',source,re.M)
    names += [namespace+'.'+name for name in re.findall(r'^theorem (\w+)',source,re.M)]
    sources[path]=digest(path)
    record=read(CHECKS+module+'.json')
    assert record['exitCode']==record['diagnosticLines']==0
    assert record['sourceSha256']==sources[path] and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB']==2048
    verify({'lean/'+m+'.lean':v for m,v in record['projectDependencySha256'].items()})
    records[module]=record
    candidates=[CHECKS+module+'-windows-memory-'+str(cap)+'.json' for cap in [2048,3072]]
    successful=[p for p in candidates if (ROOT/p).exists() and read(p)['exitCode']==0]
    assert len(successful)==1,module
    memory=memories[module]=read(successful[0])
    assert memory['peakJobMemoryMiB']<memory['windowsJobMemoryCapMiB']+4
    if memory['windowsJobMemoryCapMiB']==3072:
        lower=read(candidates[0])
        assert lower['exitCode']!=0 and lower['peakJobMemoryMiB']>=2040
    for path in [CHECKS+module+'.json',CHECKS+module+'.log',successful[0]]:
        evidence[path]=digest(path)
assert len(names)==len(set(names))==51
audit_path='lean/'+AUDIT+'.lean'
expected=''.join('import '+m+'\n' for m in MODULES)+'\n'+''.join('#print axioms '+n+'\n' for n in names)
assert (ROOT/audit_path).read_text(encoding='utf8')==expected
sources[audit_path]=digest(audit_path)
query=read(CHECKS+AUDIT+'.json')
assert query['exitCode']==0 and query['sourceStableDuringCompilation'] and query['memoryCapMiB']==2048
assert query['sourceSha256']==sources[audit_path]
verify({'lean/'+m+'.lean':v for m,v in query['projectDependencySha256'].items()})
query_memory=read(CHECKS+AUDIT+'-windows-memory-3072.json')
assert query_memory['exitCode']==0 and query_memory['peakJobMemoryMiB']<3076
lower=read(CHECKS+AUDIT+'-windows-memory-2048.json')
assert lower['exitCode']!=0 and lower['peakJobMemoryMiB']>=2040
log=(ROOT/(CHECKS+AUDIT+'.log')).read_text(encoding='utf8')
found=DEPENDENCIES.findall(log)
assert [name for name,_ in found]==names and not DEPENDENCIES.sub('',log).strip()
axioms={}
for name,raw in found:
    values=set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*',raw))
    assert values<=ALLOWED_AXIOMS,(name,values)
    axioms[name]=sorted(values)
for path in [CHECKS+AUDIT+'.json',CHECKS+AUDIT+'.log',CHECKS+AUDIT+'-windows-memory-3072.json']:
    evidence[path]=digest(path)
native=[f'{language}/Set7/{stem}.{extension}' for language,extension in [('Python','py'),('CSharp','cs')]
        for stem in (['toy_hash','Solution7_52','Solution7_53','Solution7_54'] if language=='Python'
                     else ['ToyHash','Solution7_52','Solution7_53','Solution7_54'])]
assert not set(native)&set(reserved)
retained=[WORK+name for name in ['checkpoint_collision_search.py','run_collision_search_source.py',
    'run_collision_search_with_os_cap.py']]
if mode=='finish':
    development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
        for p in sorted((ROOT/WORK/'collision-search-development').glob('*')) if p.is_file()}
else:
    development=read(TARGET)['developmentEvidenceSha256']
verify(development)
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,componentOnly=True,
    pureMathematicsOnly=True,toolchain='leanprover/lean4:v4.35.0-rc3',modules=MODULES,
    theorems=51,theoremNames=names,sourceSha256=sources,projectImportGraph=graph,
    prerequisiteSourceSha256={},sourceCompilation=records,sourceCheckEvidenceSha256=evidence,
    windowsMemoryEvidence=memories,sourceCompilerSeconds=round(sum(r['seconds'] for r in records.values()),3),
    exactNameAxiomQuery=query,exactNameQueryMemory=query_memory,axiomDependencies=axioms,
    developmentEvidenceSha256=development,retainedEvidenceSha256={p:digest(p) for p in retained},
    parentReceiptSha256={parent_path:digest(parent_path)},reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration,nativeReferenceSourceSha256={p:digest(p) for p in native},
    sourceShapedCachedSearch=True,generalSoundnessAndExactRejection=True,sameStatePigeonholeCompletion=True,
    crossImageSuccessRequiresIntersection=True,allDoubledBatchesCounted=True,
    constructionVerificationAndStorageCaps=True,legacyCounterUndercountKernelCounterexample=True,
    adaptiveFiniteUniformProbabilityModel=True,constantFree128BitTrialBudget=True,
    trialLawAssignedToActualAES=False,counterByteAndNativeCacheCorrespondenceComplete=False,
    fullP16P18ConstructionAcceptance=False,completeR104b=False,completeA6e2=False,
    completeMathematics=False,completeGoal=False,nativeCodeChanged=False,nativeCodeExecuted=False,
    remaining=['Counter-byte injectivity/width and cached-table representation correspondence',
        'Compose actual construction, parent uniqueness/rejection and bridge events',
        'State actual deterministic completion domains or quantitative sampling hypotheses',
        'Complete P16-P24 result/primary-source/errata manifest'],
    nextExecutionTask='R10.4b.1',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode=='finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET)
    for key in ['recordedAtUtc','sourceCheckpointCommit']:
        receipt[key]=saved[key]
    assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',componentOnly=True,theorems=51,
    sourceCompilerSeconds=receipt['sourceCompilerSeconds'],querySeconds=query['seconds'],
    completeR104b=False,completeGoal=False)))

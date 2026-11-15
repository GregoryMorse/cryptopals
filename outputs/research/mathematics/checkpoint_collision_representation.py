"""Check counter/cache/source correspondence without accepting the full paper round."""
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
TARGET='docs/benchmarks/collision-representation-source-checkpoint.json'
MODULES=['CollisionCounterEncoding','CollisionCacheRepresentation','CollisionSourceSearch']
AUDIT='AuditCollisionRepresentation'
PARENTS=['docs/benchmarks/collision-search-source-checkpoint.json',
         'docs/benchmarks/paper-scope-p1-p15.json']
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
parents=[read(path) for path in PARENTS]
known={}
for parent in parents:
    assert parent['passed'] and not parent['completeGoal']
    known.update(parent['sourceSha256']|parent.get('prerequisiteSourceSha256',{}))
verify(known)
reserved,configuration=parents[0]['reservedSourceSha256'],parents[0]['toolchainConfigurationSha256']
verify(reserved)
verify(configuration)
order,graph=dependency_order(MODULES)
assert 'SubgroupHost57' not in order
prerequisites={}
for module in order:
    if module not in MODULES:
        path='lean/'+module+'.lean'
        assert path in known and digest(path)==known[path],path
        prerequisites[path]=known[path]
names,sources,records,evidence,memories=[],{},{},{},{}
for module in MODULES:
    path='lean/'+module+'.lean'
    source=(ROOT/path).read_text(encoding='utf8')
    assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b',source,re.M)
    namespace,=re.findall(r'^namespace (\S+)',source,re.M)
    names.extend(namespace+'.'+name for name in re.findall(r'^theorem (\w+)',source,re.M))
    sources[path]=digest(path)
    record=records[module]=read(CHECKS+module+'.json')
    assert record['exitCode']==record['diagnosticLines']==0
    assert record['sourceSha256']==sources[path] and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB']==2048
    verify({'lean/'+m+'.lean':v for m,v in record['projectDependencySha256'].items()})
    budget=memories[module]=read(CHECKS+module+'-windows-memory-3072.json')
    assert budget['exitCode']==0 and budget['peakJobMemoryMiB']<3076
    lower=read(CHECKS+module+'-windows-memory-2048.json')
    assert lower['exitCode']!=0 and lower['peakJobMemoryMiB']>=2040
    for path in [CHECKS+module+'.json',CHECKS+module+'.log',CHECKS+module+'-windows-memory-3072.json']:
        evidence[path]=digest(path)
assert len(names)==len(set(names))==47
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
retained=[WORK+name for name in ['checkpoint_collision_representation.py',
    'run_collision_representation_source.py','run_collision_representation_with_os_cap.py',
    'collision-representation-plan.json']]
if mode=='finish':
    development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
        for p in sorted((ROOT/WORK/'collision-representation-development').glob('*')) if p.is_file()}
else:
    development=read(TARGET)['developmentEvidenceSha256']
verify(development)
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,componentOnly=True,
    pureMathematicsOnly=True,toolchain='leanprover/lean4:v4.35.0-rc3',modules=MODULES,
    theorems=47,theoremNames=names,sourceSha256=sources,prerequisiteSourceSha256=prerequisites,
    projectImportGraph=graph,sourceCompilation=records,sourceCheckEvidenceSha256=evidence,
    windowsMemoryEvidence=memories,sourceCompilerSeconds=round(sum(r['seconds'] for r in records.values()),3),
    exactNameAxiomQuery=query,exactNameQueryMemory=query_memory,axiomDependencies=axioms,
    developmentEvidenceSha256=development,retainedEvidenceSha256={p:digest(p) for p in retained},
    parentReceiptSha256={p:digest(p) for p in PARENTS},reservedSourceSha256=reserved,
    toolchainConfigurationSha256=configuration,
    nativeReferenceSourceSha256=parents[0]['nativeReferenceSourceSha256'],
    backwardCounterLoopProved=True,counterWidthAndGuardProved=True,
    keepFirstCacheAndIndexingProved=True,indexedAndHistorySearchEquivalent=True,
    oneByteSameStateCallCap=257,twoByteSameStateCallCap=65537,
    cachedCommonOutputReturned=True,crossSearchExhaustionCharacterized=True,
    algorithmicCorrespondenceOnly=True,nativeAstOrRuntimeVerified=False,
    nativeCounterTelemetryStillRequiresHandoff=True,completeR104b1=True,
    completeR104b2=False,fullP16P18ConstructionAcceptance=False,
    completeR104b=False,completeA6e2=False,completeMathematics=False,completeGoal=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,
    remaining=['Compose complete multicollision/expandable/herding controllers and work reports',
        'Retain cross-intersection, duplicate-parent and bridge exhaustion events/laws',
        'Accept P16-P24 paper/errata/conditional-probability manifest'],
    nextExecutionTask='R10.4b.2',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
verify(receipt['nativeReferenceSourceSha256'])
if mode=='finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET)
    for key in ['recordedAtUtc','sourceCheckpointCommit']:
        receipt[key]=saved[key]
    assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',componentOnly=True,theorems=47,
    prerequisites=len(prerequisites),sourceCompilerSeconds=receipt['sourceCompilerSeconds'],
    querySeconds=query['seconds'],completeR104b1=True,completeR104b=False,completeGoal=False)))

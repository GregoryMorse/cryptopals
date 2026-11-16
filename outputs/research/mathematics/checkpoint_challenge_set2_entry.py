"""Accept the complete Set 2 mathematical source and observed-only bridges."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
WORK=BASE+'challenge-set2-source/'
TARGET='docs/benchmarks/challenge-set2-entry-math-proofs.json'
COMPONENT='docs/benchmarks/challenge-ecb-entry-math-proofs.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, THEOREM, NAMESPACE, without_comments


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1];assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json');assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
result=subprocess.run([sys.executable,'-X','utf8',str(ROOT/(BASE+'checkpoint_challenge_ecb_entry.py')),'verify'],
    cwd=ROOT,capture_output=True,text=True,encoding='utf8')
assert result.returncode==0,result.stdout+result.stderr
component=read(COMPONENT);assert component['passed'] and component['completeS1R2']
modules=[f'Solution2_{i}' for i in range(9,17)]+['AuditSet2','EcbOracleDiscovery','Set2ChallengeLedger','AuditSet2ChallengeLedger']
sources=dict(component['sourceSha256']);records={};memories={};evidence={}
for module in modules:
    record=records[module]=read(WORK+module+'.json')
    assert record['exitCode']==0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB']==2048
    verify(record['projectDependencySha256'])
    assert digest('lean/'+module+'.lean')==record['sourceSha256']==digest(WORK+module+'.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines']==0
    for path,expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path]==expected,path
        sources[path]=expected
    memory=memories[module]=read(WORK+module+'-windows-memory-2048.json')
    assert memory['exitCode']==0 and memory['internalMemoryCapMiB']==memory['windowsJobMemoryCapMiB']==2048
    assert memory['peakJobMemoryMiB']<=2052
    for suffix in ['.json','.log','.lean.txt','-windows-memory-2048.json']:
        evidence[WORK+module+suffix]=digest(WORK+module+suffix)
    for imported,expected in record['importGraph'].items():
        code=without_comments((ROOT/('lean/'+imported.replace('.','/')+'.lean')).read_text(encoding='utf8'))
        assert re.findall(r'^(?:public )?import ([\w.]+)\s*$',code,re.M)==expected,imported
assert len(sources)==37 and not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    code=without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b',code),path
names=PRINT.findall((ROOT/'lean/AuditSet2ChallengeLedger.lean').read_text(encoding='utf8'))
old=PRINT.findall((ROOT/'lean/AuditSet2.lean').read_text(encoding='utf8'))
assert len(names)==len(set(names))==105 and names[:86]==old
scanned=[]
for module in [f'Solution2_{i}' for i in range(9,17)]+['EcbOracleDiscovery','Set2ChallengeLedger']:
    code=without_comments((ROOT/('lean/'+module+'.lean')).read_text(encoding='utf8'))
    namespace,=NAMESPACE.findall(code)
    scanned.extend(namespace+'.'+name for name in THEOREM.findall(code))
assert set(scanned)==set(names) and len(scanned)==105
new_names=names[86:];assert len(new_names)==19
log=(ROOT/(WORK+'AuditSet2ChallengeLedger.log')).read_text(encoding='utf8')
found=DEPENDENCIES.findall(log)
assert [name for name,_ in found]==names and not DEPENDENCIES.sub('',log).strip()
axioms={}
for name,raw in found:
    used={part.strip() for part in raw.split(',') if part.strip()}
    assert used<=ALLOWED_AXIOMS,(name,used)
    axioms[name]=sorted(used)
development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'challenge-set2-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt')==read(path)['sourceSha256']
retained=[BASE+'checkpoint_challenge_set2_entry.py',BASE+'run_challenge_set2_source.py',
    BASE+'run_challenge_set2_with_os_cap.py','docs/CHALLENGE_SET2_ENTRY_ACCEPTANCE.md']
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3',theoremNames=names,checkedExactNames=105,
    newProofNames=new_names,newProofDeclarations=19,
    checkedReceiptUnionNames=len(set(names)|set(component['theoremNames'])),
    sourceSha256=sources,sourceChecks=records,windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=evidence,developmentEvidenceSha256=development,
    axiomDependencies=axioms,retainedEvidenceSha256={p:digest(p) for p in retained},
    componentReceiptSha256={COMPONENT:digest(COMPONENT)},
    completeS2R1=True,completeD12=True,completeD14=True,
    observedLengthGrowthAndFullSuffixReadout=True,
    finiteObservedFirstDifferenceAndPrefixMetadata=True,
    paddingDependentSuffixTailSupported=True,
    observedMetadataDictionaryAndLengthNormalizationComposed=True,
    completeOriginalSuffixAfterPrefixNormalization=True,
    strictPaddingAcceptanceBothDirections=True,
    explicitEmptyWholeBadEventsForChallenges=list(range(9,17)),
    trueSecretLengthOrPrefixIndexUsedAsRuntimeInput=False,
    successfulScanOrIndexSuppliedAsRuntimeInput=False,
    sourceModelOracleContractsRemainExplicit=True,
    nativeCodeChanged=False,nativeCodeExecuted=False,nativeRouteParityFreshlyChecked=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    finalSourceCompilerSeconds=round(sum(r['compilerSeconds'] for m,r in records.items() if not m.startswith('Audit')),3),
    finalQueryCompilerSeconds=records['AuditSet2ChallengeLedger']['compilerSeconds'],
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    challenge17OrderedDispositionAccepted=False,completeR104e2=False,completeMathematics=False,completeGoal=False,
    nextTask='R10.4e.2/D1/17')
assert receipt['checkedReceiptUnionNames']==310
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=105,newDeclarations=19,
    receiptUnionNames=310,sourceUnion=len(sources),completeS2R1=True,all66Complete=False)))

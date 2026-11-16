"""Accept E1/E4 general entry proofs and existing Set 1 source/name evidence."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
WORK=BASE+'challenge-ledger-source/'
TARGET='docs/benchmarks/challenge-set1-entry-math-component.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, without_comments


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1];assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json');assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
baseline_path='docs/benchmarks/paper-scope-all-43.json'
baseline=read(baseline_path);assert baseline['passed'] and baseline['completeR104e1']
modules=['Hex','Solution1_1','Base64Inverse','Solution1_2','FixedXorHexInverse','Search',
    'Solution1_3','Solution1_3Certificate','Solution1_4','Solution1_5','Solution1_6','Solution1_7',
    'Solution1_8','Set1Entry','AuditSet1','AuditSet1Entry']
new_sources={'lean/'+m+'.lean' for m in modules}
records,memories,sources,evidence={},{},{},{}
for module in modules:
    record=records[module]=read(WORK+module+'.json')
    assert record['exitCode']==0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB']==(3072 if module=='Solution1_8' else 2048)
    verify(record['projectDependencySha256'])
    assert digest('lean/'+module+'.lean')==record['sourceSha256']==digest(WORK+module+'.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines']==0
    for path,expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path]==expected,path
        sources[path]=expected
        if path not in new_sources:assert baseline['sourceSha256'][path]==expected,path
    cap={'Solution1_3Certificate':3072,'Solution1_8':4096}.get(module,2048)
    memory=memories[module]=read(WORK+module+'-windows-memory-'+str(cap)+'.json')
    assert memory['exitCode']==0 and memory['internalMemoryCapMiB']==record['memoryCapMiB']
    assert memory['windowsJobMemoryCapMiB']==cap and memory['peakJobMemoryMiB']<=cap+4
    for suffix in ['.json','.log','.lean.txt','-windows-memory-'+str(cap)+'.json']:
        evidence[WORK+module+suffix]=digest(WORK+module+suffix)
assert set(sources)-new_sources=={'lean/AES.lean','lean/AESLinear.lean'}
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    code=without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b',code),path
for record in records.values():
    for module,expected in record['importGraph'].items():
        code=without_comments((ROOT/('lean/'+module.replace('.','/')+'.lean')).read_text(encoding='utf8'))
        actual=re.findall(r'^(?:public )?import ([\w.]+)\s*$',code,re.M)
        assert actual==expected,module
query=(ROOT/'lean/AuditSet1Entry.lean').read_text(encoding='utf8')
names=PRINT.findall(query);assert len(names)==len(set(names))==117
log=(ROOT/(WORK+'AuditSet1Entry.log')).read_text(encoding='utf8')
found=DEPENDENCIES.findall(log)
assert [n for n,_ in found]==names and not DEPENDENCIES.sub('',log).strip()
axioms={}
for name,raw in found:
    used={x.strip() for x in raw.split(',') if x.strip()}
    assert used<=ALLOWED_AXIOMS,(name,used)
    axioms[name]=sorted(used)
new_names=[n for n in names if n.startswith('Cryptopals.Set1Entry.')]
assert len(new_names)==11
development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'challenge-ledger-development')).iterdir())
    if p.is_file() and any(p.name.startswith(m+'-') for m in modules)}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt')==read(path)['sourceSha256']
# Both larger envelopes/internal limits require retained identical-source
# failures, rather than a generic statement that the machine has enough RAM.
for module,required_cap,needle in [('Solution1_3Certificate',2048,'bad_alloc'),('Solution1_8',2048,'excessive memory')]:
    matching=[]
    for path in development:
        if path.endswith('.json') and 'windows-memory' not in path:
            failed=read(path)
            if failed['module']==module and failed['exitCode'] and failed['memoryCapMiB']==required_cap:
                text=(ROOT/path).with_suffix('.log').read_text(encoding='utf8')
                if needle in text:
                    assert failed['sourceSha256']==records[module]['sourceSha256']
                    assert failed['projectDependencySha256']==records[module]['projectDependencySha256']
                    assert failed['setupSha256']==records[module]['setupSha256']
                    matching.append(path)
    assert matching,('Missing memory retry evidence',module)
retained=[BASE+'run_challenge_ledger_source.py',BASE+'run_challenge_ledger_with_os_cap.py',
    BASE+'checkpoint_set1_entry_component.py','docs/CHALLENGE_SET1_ENTRY_COMPONENT.md']
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3',theoremNames=names,checkedExactNames=117,
    newProofNames=new_names,newProofDeclarations=11,sourceModules=modules,
    freshlyCompiledSourceModules=modules,reusedExactSourceModules=['AES','AESLinear'],
    sourceSha256=sources,sourceChecks=records,windowsMemoryChecks=memories,axiomDependencies=axioms,
    sourceCheckEvidenceSha256=evidence,developmentEvidenceSha256=development,
    retainedEvidenceSha256={p:digest(p) for p in retained},baselineReceiptSha256={baseline_path:digest(baseline_path)},
    completeS1E1=True,completeS1E4=True,completeS1E6=False,completeS1R1=False,
    fullHexAndFormattedXorEntryCompositions=True,wholeActualAllLineAllKeyMeanSelection=True,
    detectorWholeGuardedReturnAndOrigin=True,uniqueScoreRecoveryConditionalOnVisibleDataModel=True,
    universalEnglishIdentifiabilityClaimed=False,officialFixtureSubstitutedForGeneralProof=False,
    challenge6WholeCandidateProgramProved=False,challenge7And8OrderedDispositionAccepted=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,reservedSourceSha256=state['protectedSourceSha256'],
    finalSourceCompilerSeconds=round(sum(r['compilerSeconds'] for m,r in records.items() if not m.startswith('Audit')),3),
    finalExactNameQueryCompilerSeconds=records['AuditSet1Entry']['compilerSeconds'],
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    completeR104e2=False,completeMathematics=False,completeGoal=False,nextTask='R10.4e.2/D1/S1-R1/E6')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=117,newProofNames=11,
    sourceClosure=len(sources),completeE1=True,completeE4=True,completeS1R1=False,next='S1-R1/E6')))

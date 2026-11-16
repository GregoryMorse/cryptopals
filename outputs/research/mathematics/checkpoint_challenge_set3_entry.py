"""Accept observed-only Set 3 entries and complete finite token counting."""
from datetime import UTC,datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
WORK=BASE+'challenge-set3-source/'
TARGET='docs/benchmarks/challenge-set3-entry-math-proofs.json'
PRIOR='docs/benchmarks/challenge-set2-entry-math-proofs.json'
PAPERS='docs/benchmarks/paper-scope-p1-p15.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS,DEPENDENCIES,PRINT,THEOREM,NAMESPACE,without_comments


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1];assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json');assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
prior=read(PRIOR);papers=read(PAPERS)
assert prior['passed'] and prior['completeS2R1'] and papers['passed']
result=subprocess.run([sys.executable,'-X','utf8',str(ROOT/(BASE+'checkpoint_challenge_set2_entry.py')),'verify'],
    cwd=ROOT,capture_output=True,text=True,encoding='utf8')
assert result.returncode==0,result.stdout+result.stderr
modules=['PaddingOracleEntry','CTRTableRecovery','TokenUniformBound','Set3ChallengeLedger','AuditSet3ChallengeLedger']
sources=dict(prior['sourceSha256']);records={};memories={};evidence={}
for module in modules:
    record=records[module]=read(WORK+module+'.json')
    assert record['exitCode']==0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB']==2048
    verify(record['projectDependencySha256'])
    assert digest('lean/'+module+'.lean')==record['sourceSha256']==digest(WORK+module+'.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines']==0
    for path,expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path]==expected,path
        sources[path]=expected
    cap=2048 if module in ['PaddingOracleEntry','CTRTableRecovery'] else 3072
    memory=memories[module]=read(WORK+module+'-windows-memory-'+str(cap)+'.json')
    assert memory['exitCode']==0 and memory['internalMemoryCapMiB']==2048 and memory['windowsJobMemoryCapMiB']==cap
    assert memory['peakJobMemoryMiB']<=cap+4
    for suffix in ['.json','.log','.lean.txt','-windows-memory-'+str(cap)+'.json']:
        evidence[WORK+module+suffix]=digest(WORK+module+suffix)
    for imported,expected in record['importGraph'].items():
        code=without_comments((ROOT/('lean/'+imported.replace('.','/')+'.lean')).read_text(encoding='utf8'))
        assert re.findall(r'^(?:public )?import ([\w.]+)\s*$',code,re.M)==expected,imported

legacy=[f'Solution3_{i}' for i in range(17,25)]+['FiniteSearch','PaddingOracleQueryBound','MTCloneObservation']
reused={};legacy_evidence={};legacy_without_windows_record=[]
for module in legacy:
    path=BASE+'paper-p1-p15-source/'+module+'.json'
    record=reused[module]=read(path)
    assert record['exitCode']==0 and record['sourceStableDuringCompilation'] and record['diagnosticLines']==0
    source='lean/'+module+'.lean'
    assert record['sourceSha256']==digest(source)==papers['sourceSha256'][source]
    assert sources[source]==record['sourceSha256']
    for suffix in ['.json','.log']:
        file=BASE+'paper-p1-p15-source/'+module+suffix
        assert (ROOT/file).is_file()
        legacy_evidence[file]=digest(file)
    memory=BASE+'paper-p1-p15-source/'+module+'-windows-memory-2048.json'
    if (ROOT/memory).is_file():legacy_evidence[memory]=digest(memory)
    else:legacy_without_windows_record.append(module)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    code=without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b',code),path
names=PRINT.findall((ROOT/'lean/AuditSet3ChallengeLedger.lean').read_text(encoding='utf8'))
assert len(names)==len(set(names))==176
scanned=[];new_names=[]
for module in legacy+modules[:4]:
    code=without_comments((ROOT/('lean/'+module+'.lean')).read_text(encoding='utf8'))
    namespace,=NAMESPACE.findall(code)
    local=[namespace+'.'+name for name in THEOREM.findall(code)]
    scanned.extend(local)
    if module in modules[:4]:new_names.extend(local)
assert set(scanned)==set(names) and len(new_names)==63
log=(ROOT/(WORK+'AuditSet3ChallengeLedger.log')).read_text(encoding='utf8')
found=DEPENDENCIES.findall(log)
assert [name for name,_ in found]==names and not DEPENDENCIES.sub('',log).strip()
axioms={}
for name,raw in found:
    used={part.strip() for part in raw.split(',') if part.strip()}
    assert used<=ALLOWED_AXIOMS,(name,used)
    axioms[name]=sorted(used)
development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'challenge-set3-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt')==read(path)['sourceSha256']
lower=[]
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        old=read(path)
        if old['module']=='TokenUniformBound' and old['exitCode'] and 'failed to read file' in (ROOT/path).with_suffix('.log').read_text(encoding='utf8'):
            for artifact,expected in old['importedArtifactSha256'].items():
                assert records['TokenUniformBound']['importedArtifactSha256'][artifact]==expected
            assert 'Mathlib.Data.Fintype.Pi' in old['importGraph']['TokenUniformBound']
            assert 'Mathlib.Data.Fintype.Pi' in records['TokenUniformBound']['importGraph']['TokenUniformBound']
            lower.append(path)
assert lower,'Missing unchanged import-baseline lower-cap evidence'
retained=[BASE+'checkpoint_challenge_set3_entry.py',BASE+'run_challenge_set3_source.py',
    BASE+'run_challenge_set3_with_os_cap.py','docs/CHALLENGE_SET3_ENTRY_ACCEPTANCE.md','lean/AuditSet3.lean']
prior_names=set(prior['theoremNames'])|set(read('docs/benchmarks/challenge-ecb-entry-math-proofs.json')['theoremNames'])
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3',theoremNames=names,checkedExactNames=176,
    newProofNames=new_names,newProofDeclarations=63,checkedReceiptUnionNames=len(prior_names|set(names)),
    sourceSha256=sources,sourceChecks=records,windowsMemoryChecks=memories,
    reusedExactSourceChecks=reused,reusedSourceCheckEvidenceSha256=legacy_evidence,
    reusedModulesWithoutStandaloneWindowsRecord=legacy_without_windows_record,
    sourceCheckEvidenceSha256=evidence,developmentEvidenceSha256=development,
    axiomDependencies=axioms,retainedEvidenceSha256={p:digest(p) for p in retained},
    priorReceiptSha256={PRIOR:digest(PRIOR),PAPERS:digest(PAPERS)},
    lowerCapImportBaselineEvidence=lower,completeS3R1=True,completeD17=True,completeD19=True,completeD21=True,
    booleanOracleOnlyCompletePaddingEntry=True,wholePaddingQueryCapPerBlock=4352,
    completeRaggedAndCommonWidthReadout=True,publicCribMasksDerivedFromCiphertext=True,
    allActual624OutputCloningReused=True,completeMatchingSetsAndAmbiguityPreserved=True,
    exactFiniteUniformTokenCounting=True,engineeringTokenBytes=32,engineeringTokenWindowMaximum=2000,
    engineeringTokenTotalFailureAtMostTwoPowMinus128=True,uniformNegativeLawRequired=True,
    mtOutputUniformityOrIndependenceAssumed=False,legacyTokenDefaultBytes=16,
    legacyTokenDefaultSilentlyStrengthened=False,uniqueSeedRecoveryConditional=True,
    nativeEngineeringProfileSelectionAndValidationOpen=True,
    nativeCodeChanged=False,nativeCodeExecuted=False,reservedSourceSha256=state['protectedSourceSha256'],
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    challenge25OrderedDispositionAccepted=False,completeR104e2=False,completeMathematics=False,completeGoal=False,
    nextTask='R10.4e.2/D1/25')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=176,newDeclarations=63,
    receiptUnionNames=receipt['checkedReceiptUnionNames'],sourceUnion=len(sources),completeS3R1=True,all66Complete=False)))

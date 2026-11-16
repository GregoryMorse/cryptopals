"""Check the complete canonical finite controller without accepting its optimized sibling."""
from datetime import UTC,datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
WORK=BASE+'gcm-finite-source/'
TARGET='docs/benchmarks/gcm-finite-core-proofs.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS,DEPENDENCIES,without_comments


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1];assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json');assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan=read(BASE+'gcm-finite-audit-plan.json')
assert plan['modules']==['GCM64CandidateBasis','GCM64ControllerRows','GCM64TerminalReadout','GCM64FiniteController']
assert len(plan['theoremNames'])==len(set(plan['theoremNames']))==41
verify(plan['sourceSha256'])
known={}
for path in plan['baselineReceipts']:
    receipt=read(path);assert receipt['passed'];known.update(receipt['sourceSha256'])
parent=read('docs/benchmarks/gcm-computed-rank-proofs.json')
assert parent['completeR39R1_1'] and parent['completeR39R1_2'] and not parent['completeGoal']
verify(parent['sourceSha256']);verify(parent['sourceCheckEvidenceSha256'])
new_sources={'lean/'+m+'.lean' for m in plan['modules']+[plan['auditModule']]}
records,memories,pins,sources={},{},{},{}
for module in [*plan['modules'],plan['auditModule']]:
    record=records[module]=read(WORK+module+'.json')
    assert record['exitCode']==0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB']==2048
    verify(record['projectDependencySha256'])
    assert digest('lean/'+module+'.lean')==record['sourceSha256']==digest(WORK+module+'.lean.txt')
    if module!=plan['auditModule']:assert record['diagnosticLines']==0
    for path,expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path]==expected
        sources[path]=expected
        if path not in new_sources:assert known[path]==expected,path
    cap=6144
    memory=memories[module]=read(WORK+module+'-windows-memory-'+str(cap)+'.json')
    assert memory['exitCode']==0 and memory['internalMemoryCapMiB']==2048
    assert memory['windowsJobMemoryCapMiB']==cap and memory['peakJobMemoryMiB']<=cap+4
    for suffix in ['.json','.log','.lean.txt','-windows-memory-'+str(cap)+'.json']:
        pins[WORK+module+suffix]=digest(WORK+module+suffix)
query=(ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found=DEPENDENCIES.findall(query)
assert [name for name,_ in found]==plan['theoremNames'] and not DEPENDENCIES.sub('',query).strip()
axioms={}
for name,raw in found:
    used={part.strip() for part in raw.split(',') if part.strip()};assert used<=ALLOWED_AXIOMS;axioms[name]=sorted(used)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    if path!='lean/'+plan['auditModule']+'.lean':
        assert not re.search(r'\b(?:sorry|admit|axiom)\b',without_comments((ROOT/path).read_text(encoding='utf8')))
development={p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'gcm-finite-development')).iterdir())
    if p.is_file() and any(p.name.startswith(m+'-') for m in plan['modules']+[plan['auditModule']])}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt')==read(path)['sourceSha256']
retained=[BASE+'gcm-finite-audit-plan.json',BASE+'run_gcm_finite_source.py',
    BASE+'run_gcm_finite_with_os_cap.py',BASE+'checkpoint_gcm_finite_core.py','docs/GCM_FINITE_CORE_WORK.md']
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    theoremNames=plan['theoremNames'],checkedExactNames=41,sourceModules=plan['modules'],sourceSha256=sources,
    axiomDependencies=axioms,sourceChecks=records,windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=pins,developmentEvidenceSha256=development,
    retainedEvidenceSha256={path:digest(path) for path in retained},
    baselineReceiptSha256={path:digest(path) for path in plan['baselineReceipts']},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']),3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    actualComputedKernelCertificateDerived=True,actualReturnedWindowCovered=True,
    actualFirstAcceptedScanDerived=True,actualNewEquationRankProgressDerived=True,
    actualTrueCandidatePreserved=True,actualWholeRankControllerDerived=False,
    completeOneStepQueryBoundDerived=True,newPopulationLawIntroduced=False,
    completeCanonicalFiniteController=True,completeCanonicalQueryBound=True,
    completeCanonicalWrongOrNoneEmpty=True,completeOptimizedWindowComposition=False,wholeNativeRecoveryVerified=False,
    reservedSourceSha256=state['protectedSourceSha256'],completeR39R1_1=True,
    completeR39R1_2=True,completeR39R1_3=False,completeR39R1=False,
    completeR104d1=False,completeR104d=False,completeMathematics=False,completeGoal=False,
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    nextTask='R10.4d.1/F1/R39-R1.3/optimized-window')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert receipt==saved
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=41,completeCanonicalFiniteController=True,completeR39R1=False,completeGoal=False)))

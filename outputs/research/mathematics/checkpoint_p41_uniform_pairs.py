"""Check retained-edit and complete affine/fallback mathematics, never native code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
WORK=BASE+'p41-count-source/'
TARGET='docs/benchmarks/p256-uniform-pair-proofs.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS,DEPENDENCIES,without_comments


def read(path): return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path, expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1]; assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json'); assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan=read(BASE+'p41-count-audit-plan.json')
assert plan['modules']==['P256UniformPairs']
assert len(plan['theoremNames'])==len(set(plan['theoremNames']))
verify(plan['sourceSha256'])
known={}
for path in plan['baselineReceipts']:
    receipt=read(path);assert receipt['passed'];known.update(receipt['sourceSha256'])
parent=read('docs/benchmarks/mathematics-first-proofs.json')
assert parent['passed']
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
    cap=plan['windowsMemoryCapsMiB'][module]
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
    for p in sorted((ROOT/(BASE+'p41-count-development')).iterdir())
    if p.is_file() and any(p.name.startswith(m+'-') for m in plan['modules']+[plan['auditModule']])}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt')==read(path)['sourceSha256']
assert len(plan['theoremNames'])==17
assert not plan['fullFieldEnumeration'] and not plan['newPointOperandDistributionLaw']
primary=read(plan['primaryReview']);assert primary['temporaryPrimaryAndRenderedEvidenceRemoved']
for path in primary['removedEvidenceSha256']:assert not (ROOT/path).exists(),path
retained=[BASE+'p41-count-audit-plan.json',BASE+'run_p41_count_source.py',BASE+'run_p41_count_with_os_cap.py',
    BASE+'checkpoint_p41_uniform_pairs.py',plan['worksheet'],plan['primaryReview']]
prime=2**256-2**224+2**192+2**96-1;gap=2**256-prime
numerator=prime*gap-gap*(gap-1)//2
assert 2*numerator+gap*gap==2*prime*gap+gap
assert prime*prime<numerator*2**33 and numerator*2**32<prime*prime and numerator<prime*gap
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3',theoremNames=plan['theoremNames'],checkedExactNames=17,
    sourceModules=plan['modules'],sourceSha256=sources,axiomDependencies=axioms,
    sourceChecks=records,windowsMemoryChecks=memories,sourceCheckEvidenceSha256=pins,
    developmentEvidenceSha256=development,retainedEvidenceSha256={path:digest(path) for path in retained},
    baselineReceiptSha256={path:digest(path) for path in plan['baselineReceipts']},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']),3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    fullFieldEnumeration=False,symbolicFiniteSumProved=True,exactCanonicalPairEventProved=True,
    exactRationalCorrectionProved=True,strictProbabilityBracket=['2^-33','2^-32'],
    cachedArithmetic={'prime':str(prime),'gap':str(gap),'eventCount':str(numerator),'totalPairs':str(prime*prime)},
    independentUniformCanonicalPrimitiveModelExplicit=True,newPopulationLawIntroduced=False,
    pointOperandDistributionProved=False,actualFaultObservationDensityProved=False,
    fullRecoveryFailureBoundProved=False,confirmedUniversalPaperErratum=False,
    modelSpecificPrecisionCorrection='The exact uniform canonical-pair rate is gap/prime minus gap*(gap-1)/(2*prime^2).',
    reservedSourceSha256=state['protectedSourceSha256'],completeP41C1=True,
    completeP41=False,completeR104d2=False,completeMathematics=False,completeGoal=False,
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,nextTask='R10.4d.2/P3/fault-result-map')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert receipt==saved
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=17,completeP41C1=True,fullRecoveryFailureBoundProved=False,completeGoal=False)))

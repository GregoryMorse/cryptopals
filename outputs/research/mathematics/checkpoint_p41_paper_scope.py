"""Accept exact P40/P40a/P41 mathematical scopes; no native execution."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT=Path(__file__).resolve().parents[3]
BASE='outputs/research/mathematics/'
REVIEW=BASE+'paper-scope-p41-review.json'
P40='docs/benchmarks/paper-scope-p40-p40a.json'
TARGET='docs/benchmarks/paper-scope-p40-p41.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, without_comments


def read(path):return json.loads((ROOT/path).read_text(encoding='utf8'))
def digest(path):return sha256((ROOT/path).read_bytes()).hexdigest()
def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path)==expected,path


mode=sys.argv[1]
assert mode in ['finish','verify']
state=read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
review=read(REVIEW)
assert review['paperIds']==['P41'] and review['pureMathematicsOnly']
assert review['mathematicalScopeReviewCompleted'] and review['allRequiredComponentsMapped']
assert review['noRequiredMathematicsMovedToNativeHandoff'] and review['completeP3']
assert not review['physicalPopulationLawsProved'] and not review['wholeFailureGuaranteeUnconditional']
assert not review['nativeCodeChanged'] and not review['nativeCodeExecuted'] and not review['freshCombinedSourceBuild']
assert review['completedRequiredRepairs']==['P41-C1','P41-R1','P41-R2','P41-R3','P41-R3.4C']
verify(review['componentReceipts']);verify(review['selectedSourceSha256'])
assert len(review['componentReceipts'])==6
assert not set(review['selectedSourceSha256']).intersection(state['protectedSourceSha256'])
known_sources,known_axioms,name_receipts,evidence={},{},{},{}
for path in review['componentReceipts']:
    component=read(path)
    assert component['passed']
    for source,expected in component['sourceSha256'].items():
        assert source not in known_sources or known_sources[source]==expected,source
        known_sources[source]=expected
    for name,used in component['axiomDependencies'].items():
        assert set(used)<=ALLOWED_AXIOMS
        assert name not in known_axioms or set(known_axioms[name])==set(used),name
        known_axioms[name]=sorted(used)
        name_receipts.setdefault(name,[]).append(path)
    for key in ['sourceCheckEvidenceSha256','retainedEvidenceSha256','developmentEvidenceSha256']:
        verify(component.get(key,{}));evidence.update(component.get(key,{}))
    if component.get('reservedSourceSha256'):
        assert component['reservedSourceSha256']==state['protectedSourceSha256']
for path,expected in review['selectedSourceSha256'].items():
    assert known_sources[path]==expected,path
    code=without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',code),path
    imported=[m for m in re.findall(r'^(?:public )?import ([\w.]+)\s*$',code,re.M)
        if (ROOT/('lean/'+m.replace('.','/')+'.lean')).is_file()]
    module=path.removeprefix('lean/').removesuffix('.lean').replace('/','.')
    assert imported==review['importGraph'][module]
    assert all(child in review['importGraph'] for child in imported)
assert len(review['selectedSourceSha256'])==662
assert len(review['resultBundles'])==review['resultBundleCount']==15
assert [r['id'] for r in review['resultBundles']]==[f'P41-{i:02}' for i in range(1,16)]
mapped=set()
for row in review['resultBundles']:
    assert row['paperId']=='P41'
    assert all(row[k] for k in ['primaryLocations','claim','domain','law','costUnits','boundary'])
    assert [d['name'] for d in row['exactDeclarations']]==row['theoremNames']
    for d in row['exactDeclarations']:
        name,path=d['name'],d['source']
        assert name in known_axioms
        assert set(d['axiomDependencies'])==set(known_axioms[name])
        assert d['checkedByReceipts']==name_receipts[name]
        assert d['sourceSha256']==review['selectedSourceSha256'][path]
        source=(ROOT/path).read_text(encoding='utf8');block=d['exactDeclarationBlock']
        assert block in source
        assert source[:source.index(block)].count('\n')+1==d['line']
        assert sha256(block.encode()).hexdigest()==d['declarationBlockSha256']
        assert name not in mapped,('Duplicate bundle assignment',name)
        mapped.add(name)
assert sorted(mapped)==review['theoremNames'] and len(mapped)==review['mappedExactEndpointCount']==1691
for path in list(review['componentReceipts'])[1:]:
    assert set(read(path)['theoremNames'])<=mapped,path
assert sum(n.startswith('Cryptopals.P256') for n in read('docs/benchmarks/mathematics-first-proofs.json')['theoremNames'])==review['baselineP256Names']==1074
for path,field in [('p41-observation-math-proofs','completeP41R1'),('p41-signed-recovery-math-proofs','completeP41R2'),('p41-recovery-budget-math-proofs','completeP41R3')]:
    assert read('docs/benchmarks/'+path+'.json')[field]
primary=read(review['primaryReview'])
assert digest(review['primaryReview'])==review['primaryReviewSha256']
assert primary['currentTextReviewOfAllNinePages'] and primary['priorRemovedEvidenceRemainsRemoved']
assert primary['confirmedNewPaperErrata']==review['confirmedNewPaperErrata']==[]
assert not primary['physicalPopulationLawIntroducedOrProved']
prior_primary=read(primary['priorVisualReview'])
assert prior_primary['temporaryPrimaryAndRenderedEvidenceRemoved']
assert primary['primaryPdfSha256FromPriorDownload']==prior_primary['primaryDownload']['sha256']

p40=read(P40)
assert p40['passed'] and p40['completeP1'] and p40['completeP2']
verify(p40['componentReceipts']);verify(p40['sourceSha256'])
verify(p40['retainedEvidenceSha256']);verify(p40['sourceCheckEvidenceSha256'])
all_sources=dict(p40['sourceSha256'])
for path,expected in review['selectedSourceSha256'].items():
    assert path not in all_sources or all_sources[path]==expected,path
    all_sources[path]=expected
all_graph=dict(p40['importGraph'])
for module,imports in review['importGraph'].items():
    assert module not in all_graph or all_graph[module]==imports,module
    all_graph[module]=imports
all_names=sorted(mapped|set(p40['theoremNames']))
all_axioms={**p40['axiomDependencies'],**{name:known_axioms[name] for name in mapped}}
paper_text=(ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins={}
for paper in ['P40','P40a','P41']:
    scope,=re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
    scope_pins[paper]=sha256(scope.encode()).hexdigest()
    if paper!='P41':assert scope_pins[paper]==p40['scopeTextSha256'][paper]
retained=[REVIEW,review['primaryReview'],primary['priorVisualReview'],
    BASE+'prepare_p41_paper_scope_review.py',BASE+'checkpoint_p41_paper_scope.py','docs/P41_RESULT_SCOPE.md']
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=['P40','P40a','P41'],resultBundleCount=26,
    resultBundles=p40['resultBundles']+[dict(**row,mathematicalScopeAccepted=True) for row in review['resultBundles']],
    mappedExactEndpointCount=len(all_names),theoremNames=all_names,axiomDependencies=all_axioms,
    sourceSha256=all_sources,importGraph=all_graph,rootModules=sorted(set(p40['rootModules']+review['rootModules'])),
    p41MappedExactEndpointCount=len(mapped),p41SourceClosure=len(review['selectedSourceSha256']),
    componentReceipts={P40:digest(P40),**review['componentReceipts']},scopeTextSha256=scope_pins,
    sourceCheckEvidenceSha256={**p40['sourceCheckEvidenceSha256'],**evidence},
    retainedEvidenceSha256={path:digest(path) for path in retained},completedRequiredRepairs=review['completedRequiredRepairs'],
    p41ReviewSteps={f'F{i}':True for i in range(1,6)},completeP41=True,
    wholeFailure={'factorization':p40['totalFailure'],
        'binaryConfigured32Bit':'Empty wrong-or-none event under the exact clear-oracle/encoded-secret domain; actual partial/empty-prefix fallback is total.',
        'signedNoWrong':'Wrong returned canonical scalar is impossible for arbitrary observations under full manual public verification.',
        'signedWholeEvent':'Wrong-or-none <=2^-128 under the displayed adaptive AlongLaw, m=140*B, 1<=B<=2^32, false-exclusion mass <=2^-175.',
        'exactRetentionVariant':'m=139*B under zero false-exclusion and the stated adaptive contraction law.',
        'physicalPopulationLawProved':False,'primitivePairRateUsedAsHazard':False},
    nativeHandoff=[
        dict(challenge=66,route='artificial binary',required='Concrete point/fault/protocol replies instantiate the exact clear-oracle domain; larger secrets retain the remaining-suffix capacity guard.',reusable='Actual finite scan/partial-prefix/manual first-insert/masked array completion, including empty prefix, exact base order and all hash collisions.'),
        dict(challenge=66,route='historical signed',required='Concrete Python/C# and historical runtime calls realize the pinned raw arithmetic, chosen full/x response projection and external seed/reply streams; the stated adaptive population laws hold for that producer.',reusable='Complete actual raw arithmetic and signed source, manual proposal/reference/public verification, prefix coverage and controller, finite counts, conditional probability and complete weighted work. No missing arithmetic/signed recovery theorem is delegated.')],
    confirmedNewPaperErrata=[],namedModelPrecisionClarification=review['namedModelPrecisionClarification'],
    repositoryDraftCoverageDefectsRepaired=True,fullPaperReproducedAtNativeABINiveau=False,
    nativeCodeChangedThisReview=False,nativeCodeExecutedThisReview=False,freshLiteralNameQuery=False,
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    reservedSourceSha256=state['protectedSourceSha256'],completeP1=True,completeP2=True,completeP3=True,
    completeR104d2=True,completeR104d=False,completeMathematics=False,completeGoal=False,nextTask='R10.4d.3')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',papers=3,bundles=26,exactNames=len(all_names),
    sourceClosure=len(all_sources),completeR104d2=True,nextTask='R10.4d.3',completeGoal=False)))

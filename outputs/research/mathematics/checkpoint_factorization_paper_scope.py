"""Accept the complete selected P40-P40a mathematical result matrix."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
REVIEW = BASE + 'paper-scope-p40-p40a-review.json'
TARGET = 'docs/benchmarks/paper-scope-p40-p40a.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ['finish', 'verify']
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
review = read(REVIEW)
assert review['paperIds'] == ['P40','P40a']
assert review['pureMathematicsOnly'] and review['mathematicalScopeReviewCompleted']
for key in ['deterministicFactorizationComplete','bothRabinDirectionsComplete','zeroConstantsAndInseparabilityCovered','completeP1','completeP2']:
    assert review[key],key
for key in ['randomizedSplitterLawIntroduced','nativeCodeChanged','nativeCodeExecuted','fullPapersImplementedOrProved','freshCombinedSourceBuild','completeR104d2']:
    assert not review[key],key
assert len(review['componentReceipts']) == 2
verify(review['componentReceipts']);verify(review['selectedSourceSha256'])
assert not set(review['selectedSourceSha256']).intersection(state['protectedSourceSha256'])
evidence, known_sources, known_axioms, name_receipts = {}, {}, {}, {}
for path in review['componentReceipts']:
    receipt = read(path)
    assert receipt['passed']
    for source, expected in receipt['sourceSha256'].items():
        assert source not in known_sources or known_sources[source] == expected, source
        known_sources[source] = expected
    for name, dependencies in receipt['axiomDependencies'].items():
        assert set(dependencies) <= ALLOWED_AXIOMS
        assert name not in known_axioms or set(known_axioms[name]) == set(dependencies), name
        known_axioms[name] = sorted(dependencies)
        name_receipts.setdefault(name, []).append(path)
    for key in ['sourceCheckEvidenceSha256', 'retainedEvidenceSha256', 'developmentEvidenceSha256']:
        verify(receipt.get(key, {}))
        evidence.update(receipt.get(key, {}))
    if receipt.get('reservedSourceSha256'):
        assert receipt['reservedSourceSha256'] == state['protectedSourceSha256']
for path, expected in review['selectedSourceSha256'].items():
    assert known_sources[path] == expected, path
    code = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b', code), path
    imported = [name for name in re.findall(r'^(?:public )?import ([\w.]+)', code, re.M)
        if (ROOT / ('lean/' + name.replace('.', '/') + '.lean')).is_file()]
    module = path.removeprefix('lean/').removesuffix('.lean').replace('/', '.')
    assert imported == review['importGraph'][module]
    assert all(child in review['importGraph'] for child in imported)

expected_ids = {f'{paper}-{index:02}' for paper,count in [('P40',8),('P40a',3)] for index in range(1,count+1)}
assert len(review['resultBundles'])==review['resultBundleCount']==11
assert {row['id'] for row in review['resultBundles']}==expected_ids
mapped = set()
for row in review['resultBundles']:
    assert row['paperId'] in review['paperIds']
    assert all(row[key] for key in ['primaryLocations', 'claim', 'domain', 'law', 'costUnits', 'boundary'])
    assert [item['name'] for item in row['exactDeclarations']] == row['theoremNames']
    for declaration in row['exactDeclarations']:
        name, path = declaration['name'], declaration['source']
        assert name in known_axioms
        assert set(declaration['axiomDependencies']) == set(known_axioms[name])
        assert declaration['checkedByReceipts'] == name_receipts[name]
        assert declaration['sourceSha256'] == review['selectedSourceSha256'][path]
        source = (ROOT / path).read_text(encoding='utf8')
        block = declaration['exactDeclarationBlock']
        assert block in source
        assert source[:source.index(block)].count('\n') + 1 == declaration['line']
        assert sha256(block.encode()).hexdigest() == declaration['declarationBlockSha256']
        mapped.add(name)
assert sorted(mapped)==review['theoremNames'] and len(mapped)==review['mappedExactEndpointCount']==387
assert len(review['selectedSourceSha256'])==44
full=read('docs/benchmarks/complete-polynomial-proofs.json')
assert full['passed'] and len(full['theoremNames'])==382 and set(full['theoremNames'])<=mapped
assert review['requiredMathematicalRepairs']==[]
primary=read(review['primaryReview']);assert digest(review['primaryReview'])==review['primaryReviewSha256']
assert not primary['P40']['fullTextReviewed'] and primary['P40']['publisherDownloadFailure']=='HTTP Error 403: Forbidden'
assert primary['P40a']['publisherMetadataAndAbstractReviewed'] and not primary['P40a']['fullTextReviewed']
assert primary['confirmedNewErrata']==review['confirmedNewErrata']==[] and not primary['newPopulationLawIntroduced']
paper_text=(ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8');scope_pins={}
for paper in review['paperIds']:
    scope,=re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
    scope_pins[paper]=sha256(scope.encode()).hexdigest()
retained=[REVIEW,review['primaryReview'],BASE+'prepare_factorization_scope_review.py',
    BASE+'checkpoint_factorization_paper_scope.py','docs/FACTORIZATION_PAPER_SCOPE_WORK.md']
receipt=dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=review['paperIds'],resultBundleCount=11,
    resultBundles=[dict(**row,mathematicalScopeAccepted=True) for row in review['resultBundles']],
    mappedExactEndpointCount=387,theoremNames=review['theoremNames'],
    axiomDependencies={name:known_axioms[name] for name in review['theoremNames']},
    sourceSha256=review['selectedSourceSha256'],importGraph=review['importGraph'],rootModules=review['rootModules'],
    componentReceipts=review['componentReceipts'],scopeTextSha256=scope_pins,
    sourceCheckEvidenceSha256=evidence,retainedEvidenceSha256={path:digest(path) for path in retained},
    all382SourceEndpointsMapped=True,fieldAndTracePrerequisitesMapped=5,
    freshLiteralNameQuery=False,freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    totalFailure=dict(nonzeroFactorization='Empty whole incorrect-or-none event; complete computed producer and accepting source checker.',
        zero='Intended rejection, not an omitted failure event.',constants='Exact nonzero scalar with empty irreducible entries.',
        irreducibility='Deterministic iff theorem on the actual guarded input; no false positive/negative classification.',
        randomizedSplitterLawIntroduced=False),
    primaryFullTextLimitations={'P40':'Publisher PDF inaccessible; independent used-source mathematics, no full-text erratum claim.',
        'P40a':'Publisher metadata/abstract only; deterministic criterion independently derived in both directions.'},
    nativeHandoff='Concrete coefficient serialization, host runtime and parent protocol interpretation; no missing algebraic/splitter completion premise.',
    nativeCodeChangedThisReview=False,nativeCodeExecutedThisReview=False,fullPapersImplementedOrProved=False,
    reservedSourceSha256=state['protectedSourceSha256'],completeP1=True,completeP2=True,completeP3=False,
    completeR104d2=False,completeR104d=False,completeMathematics=False,completeGoal=False,
    nextTask='R10.4d.2/P3')
if mode=='finish':(ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved=read(TARGET);receipt['recordedAtUtc']=saved['recordedAtUtc'];assert saved==receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',papers=2,bundles=11,exactNames=387,completeP1=True,completeP2=True,completeR104d2=False,nextTask='R10.4d.2/P3')))

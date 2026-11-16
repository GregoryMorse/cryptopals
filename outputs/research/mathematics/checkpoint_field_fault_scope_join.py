"""Accept exactly six field/factorization/fault paper scopes by checked receipt union."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/paper-scope-p37-p41.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected,path


mode = sys.argv[1]
assert mode in ('finish','verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
specification = [
    ('docs/benchmarks/paper-scope-p37-p39.json','completeR104d1',['P37','P38','P39'],21),
    ('docs/benchmarks/paper-scope-p40-p41.json','completeR104d2',['P40','P40a','P41'],26),
]
sources, axioms, graph, bundles, provenance, papers = {},{},{},[],{},[]
pins = {}
components = {}
for path,flag,expected_papers,expected_bundles in specification:
    receipt = components[path] = read(path)
    assert receipt['passed'] and receipt[flag] and not receipt['completeGoal']
    assert receipt['pureMathematicsOnly'] and not receipt['freshCombinedSourceBuild']
    assert receipt['reservedSourceSha256'] == state['protectedSourceSha256']
    assert receipt['paperIds'] == expected_papers
    assert len(receipt['resultBundles']) == receipt['resultBundleCount'] == expected_bundles
    assert all(row['mathematicalScopeAccepted'] for row in receipt['resultBundles'])
    verify(receipt['sourceSha256'])
    verify(receipt['retainedEvidenceSha256'])
    verify(receipt.get('sourceCheckEvidenceSha256',{}))
    verify(receipt['componentReceipts'])
    pins[path] = digest(path)
    papers.extend(receipt['paperIds'])
    bundles.extend(receipt['resultBundles'])
    for source,expected in receipt['sourceSha256'].items():
        assert source not in sources or sources[source] == expected,source
        assert source not in state['protectedSourceSha256']
        sources[source] = expected
    for name,used in receipt['axiomDependencies'].items():
        assert set(used) <= ALLOWED_AXIOMS
        assert name not in axioms or set(axioms[name]) == set(used),name
        axioms[name] = sorted(used)
        provenance.setdefault(name,[]).append(path)
    for module,children in receipt['importGraph'].items():
        assert module not in graph or graph[module] == children,module
        graph[module] = children
expected = ['P37','P38','P39','P40','P40a','P41']
assert len(papers) == len(set(papers)) == 6 and set(papers) == set(expected)
assert len(bundles) == len({row['id'] for row in bundles}) == 47
names = sorted({name for row in bundles for name in row['theoremNames']})
assert set(names) == set(axioms)
for source in sources:
    code = without_comments((ROOT/source).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',code),source
    module = source[5:-5].replace('/','.')
    actual = [name for name in re.findall(r'^(?:public )?import ([\w.]+)',code,re.M)
        if (ROOT/('lean/'+name.replace('.','/')+'.lean')).is_file()]
    assert actual == graph[module],module
    assert all(child in graph for child in actual),module
boundaries = {
    'GCM':'Actual manual field/byte/GHASH and complete finite controller/affine mathematics are checked. Native authentic-packet, same-mask and response Correct/AffineCorrect interpretations remain explicit.',
    'passiveGCM':'Arbitrary passive transcripts retain uniqueness/admission premises; the deterministic chosen-pair route derives the nonzero polynomial and full finite completion.',
    'factorization':'Zero/constants/inseparability/multiplicity and complete deterministic source fallback are covered. No randomized splitting law or inaccessible full-paper theorem is inferred.',
    'irreducibility':'Both actual cached Rabin directions and manual prime-divisor/remainder loops are proved; no PARI/GP primality or irreducibility oracle is trusted.',
    'faultArithmetic':'The exact bounded raw arithmetic and computed geometric group domains stay separate from runtime ABI/order and concrete protocol full/x observation.',
    'signedRecovery':'All canonical signed-prefix cases, actual bounded producer/controller, independent public verification and complete work are proved. Quantitative physical adaptive population laws remain explicit hypotheses; representatives and paper means do not prove them.',
    'binaryFallback':'The actual partial/empty-prefix fallback is total on its configured encoded 32-bit domain. Larger secret intervals retain their remaining-suffix/capacity guard.',
    'costModel':'Complete stated arithmetic/kernel source models, not CPU cycles, compiler/AST or whole-runtime heap bounds.',
}
rows = [dict(paperId=paper,resultBundleIds=[row['id'] for row in bundles if row['paperId']==paper],
    mathematicalScopeAccepted=True,paperSecurityReductionClaimed=False) for paper in expected]
paper_text=(ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins={}
for component in components.values():
    for paper,expected_hash in component['scopeTextSha256'].items():
        scope,=re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
        assert sha256(scope.encode()).hexdigest()==expected_hash,paper
        scope_pins[paper]=expected_hash
assert set(scope_pins)==set(expected)
retained = [BASE+'checkpoint_field_fault_scope_join.py','docs/FIELD_FAULT_SCOPE_ACCEPTANCE.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=expected,paperCount=6,rows=rows,resultBundles=bundles,resultBundleCount=47,
    theoremNames=names,checkedReceiptUnionNames=len(names),axiomDependencies=axioms,
    sourceNameProvenance=provenance,sourceSha256=sources,importGraph=graph,
    componentReceiptSha256=pins,scopeTextSha256=scope_pins,retainedEvidenceSha256={path:digest(path) for path in retained},
    reservedSourceSha256=state['protectedSourceSha256'],standardAxiomAuditPassed=True,
    mathematicalBoundaries=boundaries,completeRequiredScopedSubsets=True,
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    nativeCodeChanged=False,nativeCodeExecuted=False,
    allHostRecoveryBudgetsDischarged=False,allPaperProbabilityLawsUnconditional=False,
    completeR104d1=True,completeR104d2=True,completeR104d3=True,
    completeR104d=True,completeA6e2=False,completeMathematics=False,completeGoal=False,
    nextExecutionRound='R10.4e',nextExecutionTask='R10.4e.1')
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',paperIds=6,resultBundles=47,
    mappedExactNames=len(names),sourceClosure=len(sources),completeR104d=True,completeGoal=False)))

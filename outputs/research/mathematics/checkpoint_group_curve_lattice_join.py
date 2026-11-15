"""Accept exactly thirteen group/curve/lattice paper scopes by checked receipt union."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/paper-scope-p25-p36.json'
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
    ('docs/benchmarks/paper-scope-p25-p27-p31.json','completeR104c1',['P25','P26','P27','P31'],24),
    ('docs/benchmarks/paper-scope-p28-p30a.json','completeR104c2',['P28','P29','P30','P30a'],26),
    ('docs/benchmarks/paper-scope-p32-p36.json','completeR104c3',['P32','P33','P34','P35','P36'],29),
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
expected = ['P'+str(i) for i in range(25,31)]+['P30a']+['P'+str(i) for i in range(31,37)]
assert len(papers) == len(set(papers)) == 13 and set(papers) == set(expected)
assert len(bundles) == len({row['id'] for row in bundles}) == 79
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
    'finiteGroup':'Exact-order/coverage/canonical domains and complete finite fallback remain visible; no kangaroo landing law is inferred.',
    'coordinatesAndSigns':'Parity completion, zero/infinity and canonical ranges remain distinct from a native tagged observation or its population law.',
    'curveOrder':'Both actual order routes and guarded factor parity retain their prime/smooth/unit-check domains and supported cost exponents; no tighter literature or useful-prime-density theorem is imported.',
    'latticeReadout':'The fixed row-one/public-check theorem and the finite geometric separation domain are explicit; neither is a fresh-data recovery distribution theorem.',
    'partialNonceProbability':'P33 is context and P35 is a transfer audit; their original DH/discrepancy/CVP theorems are not claimed formalized or automatically applicable.',
    'parameterSearch':'Deterministic primality/key/point certificates do not supply an arbitrary parameter-search success probability.',
}
rows = [dict(paperId=paper,resultBundleIds=[row['id'] for row in bundles if row['paperId']==paper],
    mathematicalScopeAccepted=True,
    originalPaperTheoremTransferred=paper not in ['P33','P35']) for paper in expected]
retained = [BASE+'checkpoint_group_curve_lattice_join.py','docs/GROUP_CURVE_LATTICE_ACCEPTANCE.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=expected,paperCount=13,rows=rows,resultBundles=bundles,resultBundleCount=79,
    theoremNames=names,checkedReceiptUnionNames=len(names),axiomDependencies=axioms,
    sourceNameProvenance=provenance,sourceSha256=sources,importGraph=graph,
    componentReceiptSha256=pins,retainedEvidenceSha256={path:digest(path) for path in retained},
    reservedSourceSha256=state['protectedSourceSha256'],standardAxiomAuditPassed=True,
    mathematicalBoundaries=boundaries,completeRequiredScopedSubsets=True,
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    nativeCodeChanged=False,nativeCodeExecuted=False,
    allHostRecoveryBudgetsDischarged=False,allPaperProbabilityLawsUnconditional=False,
    completeR104c1=True,completeR104c2=True,completeR104c3=True,completeR104c4=True,
    completeR104c=True,completeA6e2=False,completeMathematics=False,completeGoal=False,
    nextExecutionRound='R10.4d',nextExecutionTask='R10.4d.1')
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',paperIds=13,resultBundles=79,
    mappedExactNames=len(names),sourceClosure=len(sources),completeR104c=True,completeGoal=False)))

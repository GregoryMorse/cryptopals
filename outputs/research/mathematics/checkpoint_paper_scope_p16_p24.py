"""Join the three accepted subscopes to exactly nine research-paper IDs."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/paper-scope-p16-p24.json'
CHILDREN = [
    ('docs/benchmarks/paper-scope-p16-p18.json','completeR104b3'),
    ('docs/benchmarks/paper-scope-p19-p20.json','completeR104b4'),
    ('docs/benchmarks/paper-scope-p21-p24.json','completeR104b5'),
]


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT), path
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish','verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
bundles, paper_ids, axioms, sources, scope_pins = [], [], {}, {}, {}
for path, field in CHILDREN:
    child = read(path)
    assert child['passed'] and child[field] and not child['completeGoal']
    assert all(row['mathematicalScopeAccepted'] for row in child['resultBundles'])
    for key in ['sourceSha256','scopeTextSha256','retainedEvidenceSha256',
            'sourceCheckEvidenceSha256','sourceEvidenceSha256','componentReceiptSha256',
            'baselineReceiptSha256','cachedDataSha256','reservedSourceSha256','toolchainConfigurationSha256']:
        if key != 'scopeTextSha256':
            verify(child.get(key,{}))
    assert child['reservedSourceSha256'] == state['protectedSourceSha256']
    for source, expected in child['sourceSha256'].items():
        assert source not in sources or sources[source] == expected, source
        sources[source] = expected
    for name, dependencies in child['axiomDependencies'].items():
        assert set(dependencies) <= {'Classical.choice','propext','Quot.sound'}
        assert name not in axioms or set(axioms[name]) == set(dependencies)
        axioms[name] = sorted(dependencies)
    paper_ids += child['paperIds']
    bundles += [dict(**row,acceptedByScope=path) for row in child['resultBundles']]
    scope_pins.update(child['scopeTextSha256'])
assert paper_ids == ['P'+str(i) for i in range(16,25)]
assert len(bundles) == len({row['id'] for row in bundles}) == 68
assert len(axioms) == 3679
assert all(set(row['theoremNames']) <= set(axioms) for row in bundles)
paper_text = (ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
for paper in paper_ids:
    scope, = re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
    assert sha256(scope.encode()).hexdigest() == scope_pins[paper]
retained = ['docs/PAPER_SCOPE_P16_P24_WORK.md',BASE+'checkpoint_paper_scope_p16_p24.py']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=paper_ids,paperCount=9,resultBundleCount=68,resultBundles=bundles,
    rows=[dict(paperId=paper,resultBundleIds=[row['id'] for row in bundles if row['paperId']==paper],
        mathematicalScopeAccepted=True) for paper in paper_ids],
    componentReceiptSha256={path:digest(path) for path,_ in CHILDREN},
    sourceSha256=sources,scopeTextSha256=scope_pins,theoremNames=sorted(axioms),
    checkedReceiptUnionNames=3679,axiomDependencies=axioms,standardAxiomAuditPassed=True,
    retainedEvidenceSha256={path:digest(path) for path in retained},
    reservedSourceSha256=state['protectedSourceSha256'],
    toolchainConfigurationSha256={path:digest(path) for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    probabilityBoundaries=dict(P16P18='Full conditional offline/online whole-failure allocation; concrete AES law not proved.',
        P19P20='Complete source failure event empty; paper sampling/affine expected-price laws remain explicit.',
        P21P24='H_RC4 and sampling/product law give full operational 3*2^-130 bound including rejection; empirical validation rejection is not silently bounded.'),
    confirmedErrata=['P17-E1','P17-E2','P19-E1','P20-E1','P20-E2','P20-E3','P22-E1'],
    authorCorrectionsAndSuspectedErrataRetained=True,
    nativeCodeChanged=False,nativeCodeExecuted=False,newRC4Queries=0,
    concretePopulationHypothesesProved=False,allHostRecoveryBudgetsDischarged=False,
    freshJoined3679Query=False,freshCombinedSourceBuild=False,
    completeR104b1=True,completeR104b2=True,completeR104b3=True,completeR104b4=True,
    completeR104b5=True,completeR104b6=True,completeR104b=True,
    completeA6e2=False,completeMathematics=False,completeGoal=False,
    nextExecutionTask='R10.4c.1',nextExecutionRound='R10.4c',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc','sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',papers=9,bundles=68,
    checkedReceiptUnionNames=3679,completeR104b=True,completeGoal=False)))

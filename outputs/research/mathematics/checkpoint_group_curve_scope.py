"""Accept the complete four-paper group/coordinate mathematical matrix."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
REVIEW = BASE+'paper-scope-p25-p27-p31-review.json'
TARGET = 'docs/benchmarks/paper-scope-p25-p27-p31.json'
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
review = read(REVIEW)
assert review['paperIds'] == ['P25','P26','P27','P31']
assert review['pureMathematicsOnly'] and review['mathematicalScopeReviewCompleted']
assert review['requiredRepairsSourceClosed'] and review['finiteGroupAndCoordinateReviewComplete']
assert not review['fullPapersImplementedOrProved'] and not review['randomLandingLawProved']
assert not review['hostOrOracleMeaningProved'] and not review['universalNativeSecretRecoveryProved']
assert len(review['componentReceipts']) == 5
verify(review['componentReceipts'])
verify(review['selectedSourceSha256'])
assert not set(review['selectedSourceSha256']).intersection(state['protectedSourceSha256'])
assert 'SubgroupHost57' not in review['importGraph']
evidence,known_sources,known_axioms,name_receipts = {},{},{},{}
for path in review['componentReceipts']:
    receipt = read(path)
    assert receipt['passed']
    for source,expected in receipt['sourceSha256'].items():
        assert source not in known_sources or known_sources[source] == expected
        known_sources[source] = expected
    for name,dependencies in receipt['axiomDependencies'].items():
        assert set(dependencies) <= ALLOWED_AXIOMS
        assert name not in known_axioms or set(known_axioms[name]) == set(dependencies)
        known_axioms[name] = sorted(dependencies)
        name_receipts.setdefault(name,[]).append(path)
    for key in ['sourceCheckEvidenceSha256','retainedEvidenceSha256','developmentEvidenceSha256']:
        verify(receipt.get(key,{}))
        evidence.update(receipt.get(key,{}))
    if path != 'docs/benchmarks/mathematics-first-proofs.json':
        assert receipt['reservedSourceSha256'] == state['protectedSourceSha256']
for path,expected in review['selectedSourceSha256'].items():
    assert known_sources[path] == expected,path
    code = without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',code),path
    imported = [name for name in re.findall(r'^(?:public )?import ([\w.]+)',code,re.M)
        if (ROOT/('lean/'+name.replace('.','/')+'.lean')).is_file()]
    module = path.removeprefix('lean/').removesuffix('.lean').replace('/','.')
    assert imported == review['importGraph'][module]
    assert all(dependency in review['importGraph'] for dependency in imported)

expected_ids = {f'{paper}-{index:02}' for paper,count in [('P25',5),('P26',5),('P27',5),('P31',9)]
    for index in range(1,count+1)}
assert {row['id'] for row in review['resultBundles']} == expected_ids
assert len(review['resultBundles']) == review['resultBundleCount'] == 24
mapped = set()
for row in review['resultBundles']:
    assert row['paperId'] in review['paperIds']
    assert all(row[key] for key in ['primaryLocations','claim','domain','law','costUnits','boundary'])
    assert [entry['name'] for entry in row['exactDeclarations']] == row['theoremNames']
    for declaration in row['exactDeclarations']:
        name,path = declaration['name'],declaration['source']
        assert name in known_axioms and set(declaration['axiomDependencies']) == set(known_axioms[name])
        assert declaration['checkedByReceipts'] == name_receipts[name]
        assert declaration['sourceSha256'] == review['selectedSourceSha256'][path]
        source = (ROOT/path).read_text(encoding='utf8')
        block = declaration['exactDeclarationBlock']
        assert block in source
        assert source[:source.index(block)].count('\n')+1 == declaration['line']
        assert sha256(block.encode()).hexdigest() == declaration['declarationBlockSha256']
        mapped.add(name)
assert sorted(mapped) == review['theoremNames'] and len(mapped) == review['mappedExactEndpointCount']
for path,fields in {
    'docs/benchmarks/group-prime-power-proofs.json':['completeD1','completeD2','completeD3'],
    'docs/benchmarks/interval-walk-proofs.json':['completeK1','completeK2'],
    'docs/benchmarks/sign-parity-proofs.json':['completeS1','completeS2','completeS3',
        'oldObservationCounterexampleProved','publishedParametersDischarged','nonvacuousWholeCanonicalDomain',
        'completeWrongOrNoResultEventEmpty','classificationCannotRejectValidObservation',
        'classificationBadEventContainedInTagCollision'],
    'docs/benchmarks/group-curve-legacy-name-checkpoint.json':['completeLegacyNameEvidence'],
}.items():
    assert all(read(path)[field] for field in fields)
parity = read('docs/benchmarks/sign-parity-proofs.json')
assert parity['tagBudget']['totalComparisons'] == 1418038
assert not parity['tagBudget']['populationLawProved'] and not parity['nativeRecoveryGuaranteeProved']
primary = read(review['primaryReview'])
assert digest(review['primaryReview']) == review['primaryReviewSha256']
assert primary['temporaryPrimaryAndRenderedEvidenceRemoved']
assert all(not (ROOT/path).exists() for path in primary['removedEvidenceSha256'])
paper_text = (ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins = {}
for paper in review['paperIds']:
    scope, = re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
    scope_pins[paper] = sha256(scope.encode()).hexdigest()
retained = [REVIEW,review['primaryReview'],BASE+'prepare_group_curve_scope_review.py',
    BASE+'checkpoint_group_curve_scope.py','docs/GROUP_CURVE_PAPER_SCOPE_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    paperIds=review['paperIds'],resultBundleCount=24,
    resultBundles=[dict(**row,mathematicalScopeAccepted=True) for row in review['resultBundles']],
    mappedExactEndpointCount=len(mapped),theoremNames=review['theoremNames'],
    axiomDependencies={name:known_axioms[name] for name in review['theoremNames']},
    sourceSha256=review['selectedSourceSha256'],importGraph=review['importGraph'],rootModules=review['rootModules'],
    componentReceipts=review['componentReceipts'],scopeTextSha256=scope_pins,
    sourceCheckEvidenceSha256=evidence,retainedEvidenceSha256={path:digest(path) for path in retained},
    completedRequiredRepairs=review['newRequiredRepairs'],freshLiteralNameQuery=False,
    freshComponentQueries=dict(primePower=21,intervalWalk=20,legacy=47,signParity=31),
    freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    totalFailure=dict(directCoordinateCompletion='Empty on the stated exact-order/coverage/observation domain.',
        parityClassification='No valid-observation rejection; any error lies inside the candidate-observation collision.',
        conditionalTagUnionArithmetic='1418038 * 2^128 <= 2^256',tagPopulationLawProved=False,
        randomLandingLawProved=False),
    nativeHandoff=parity['nativeHandoff'],nativeCodeChangedThisReview=False,nativeCodeExecutedThisReview=False,
    fullPapersImplementedOrProved=False,universalNativeSecretRecoveryProved=False,
    reservedSourceSha256=state['protectedSourceSha256'],toolchainConfigurationSha256={path:digest(path)
        for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeC1=True,completeC2=True,completeC3=True,completeR104c1=True,completeR104c=False,
    completeMathematics=False,completeGoal=False,nextExecutionTask='R10.4c.2')
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',papers=4,bundles=24,
    mappedEndpoints=len(mapped),completeR104c1=True,nextTask='R10.4c.2',completeGoal=False)))

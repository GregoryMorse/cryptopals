"""Accept the complete selected P37-P39 mathematical result matrix."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
REVIEW = BASE + 'paper-scope-p37-p39-review.json'
TARGET = 'docs/benchmarks/paper-scope-p37-p39.json'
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
assert review['paperIds'] == ['P37', 'P38', 'P39']
assert review['pureMathematicsOnly'] and review['mathematicalScopeReviewCompleted']
assert review['legacySourceNamesChecked'] and review['deterministicCompletionOnExplicitObservationDomain']
for key in ['newPopulationLawIntroduced', 'fullPapersImplementedOrProved', 'hostOrOracleMeaningProved',
            'universalNativeSecretRecoveryProved', 'nativeCodeChanged', 'nativeCodeExecuted',
            'freshCombinedSourceBuild', 'paperConstructionSecurityReductionProved',
            'arbitraryPassiveTranscriptCompletionClaimed']:
    assert not review[key], key
assert len(review['componentReceipts']) == 8
verify(review['componentReceipts'])
verify(review['selectedSourceSha256'])
assert not set(review['selectedSourceSha256']).intersection(state['protectedSourceSha256'])
assert 'SubgroupHost57' not in review['importGraph']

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

expected_ids = {f'{paper}-{index:02}' for paper, count in [('P37', 5), ('P38', 5), ('P39', 11)] for index in range(1, count + 1)}
assert len(review['resultBundles']) == review['resultBundleCount'] == 21
assert {row['id'] for row in review['resultBundles']} == expected_ids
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
assert sorted(mapped) == review['theoremNames'] and len(mapped) == review['mappedExactEndpointCount'] == 801
assert len(review['selectedSourceSha256']) == 127
legacy = read('docs/benchmarks/gcm-paper-legacy-proofs.json')
assert legacy['completeLegacyNameEvidence'] and legacy['missingLegacySourcesNowFreshChecked']
assert legacy['checkedExactNames'] == 155 and len(legacy['sourceModules']) == 5
assert read('docs/benchmarks/gcm-finite-controller-proofs.json')['completeR39R1']
assert read('docs/benchmarks/gcm-affine-completion-proofs.json')['completeR39R2']
assert review['completedRequiredRepairs'] == ['R39-R1', 'R39-R2']
assert read('docs/benchmarks/gcm-affine-completion-proofs.json')['affineForcedRowsForEveryFieldWord']
primary = read(review['primaryReview'])
assert digest(review['primaryReview']) == review['primaryReviewSha256']
assert primary['temporaryPrimaryAndRenderedEvidenceRemoved']
assert primary['confirmedNewErrata'] == review['primaryErrata']['confirmedNew'] == []
assert not primary['newPopulationLawIntroduced']
assert all(primary[paper]['locations'] for paper in [*review['paperIds'], 'S10'])

paper_text = (ROOT / 'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins = {}
for paper in review['paperIds']:
    scope, = re.findall(r'^### ' + paper + r' [^\n]*\n.*?(?=^### |^## |\Z)', paper_text, re.M | re.S)
    scope_pins[paper] = sha256(scope.encode()).hexdigest()
retained = [REVIEW, review['primaryReview'], BASE + 'prepare_gcm_paper_scope_review.py',
    BASE + 'checkpoint_gcm_paper_scope.py', 'docs/GCM_PAPER_SCOPE_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    paperIds=review['paperIds'], resultBundleCount=21,
    resultBundles=[dict(**row, mathematicalScopeAccepted=True) for row in review['resultBundles']],
    mappedExactEndpointCount=len(mapped), theoremNames=review['theoremNames'],
    axiomDependencies={name: known_axioms[name] for name in review['theoremNames']},
    sourceSha256=review['selectedSourceSha256'], importGraph=review['importGraph'], rootModules=review['rootModules'],
    componentReceipts=review['componentReceipts'], scopeTextSha256=scope_pins,
    sourceCheckEvidenceSha256=evidence, retainedEvidenceSha256={path: digest(path) for path in retained},
    completedRequiredRepairs=review['completedRequiredRepairs'], freshLiteralNameQuery=False,
    freshComponentQueries=dict(legacy=155, completeController=148, affineCompletion=29),
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    totalFailure=dict(passiveThreeTranscript='Sound; completion retains uniqueness. Not a universal wrong-or-none claim.',
        chosenPair='Empty wrong-or-none event on authentic same-mask/distinct-pair/nonzero-rich-polynomial domain; the chosen one-block first pair derives nonzero.',
        truncatedController='Empty whole wrong-or-none event under Correct; query cap 16646018 including readout.',
        completeAffine='Empty whole wrong-or-none/invalid-result event under Correct and AffineCorrect; affine rejection included, query cap 16646020.',
        newPopulationLawProved=False),
    nativeHandoff=[
        dict(challenge=63, required='Authentic reused-mask packet interpretation, chosen distinct one-block capability, decoded block lists and concrete new-packet freshness.',
             reusable='Complete polynomial/root/uniqueness/manual inverse/forgery theorems; no hidden algebraic or successful-factorization premise.'),
        dict(challenge=64, required='Actual nonzero edit packet and truncated-tag Boolean response realize Correct for the same field word.',
             reusable='Actual manual rows/kernel/selector/scan/rank/readout and complete finite controller; no successful trace or rank-acquisition law remains.'),
        dict(challenge=65, required='Half/full-size packet embedding and actual affine/fallback responses realize AffineCorrect and Correct; nonzero edit or changed length realizes packet freshness.',
             reusable='Actual complete affine solver, all-word forced cancellation, retained accepted edit, full selection/count/failure composition; no affine-success assumption.')],
    primaryErrata=review['primaryErrata'], nativeCodeChangedThisReview=False, nativeCodeExecutedThisReview=False,
    fullPapersImplementedOrProved=False, universalNativeSecretRecoveryProved=False,
    reservedSourceSha256=state['protectedSourceSha256'], toolchainConfigurationSha256={path: digest(path)
        for path in ['lean/lean-toolchain', 'lean/lakefile.toml', 'lean/lake-manifest.json']},
    completeF1=True, completeF2=True, completeF3=True, completeR104d1=True, completeR104d=False,
    completeMathematics=False, completeGoal=False, nextExecutionTask='R10.4d.2')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', papers=3, bundles=21,
    mappedEndpoints=len(mapped), completeR104d1=True, nextTask='R10.4d.2', completeGoal=False)))

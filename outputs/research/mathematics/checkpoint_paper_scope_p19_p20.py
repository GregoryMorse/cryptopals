"""Accept the reviewed MD4 paper subsets using immutable component evidence."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
REVIEW = BASE + 'paper-scope-p19-p20-review.json'
TARGET = 'docs/benchmarks/paper-scope-p19-p20.json'
STANDARD_AXIOMS = {'Classical.choice', 'propext', 'Quot.sound'}
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT), path
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
assert read(BASE + 'controller-wip.json')['liveOwnedProcess'] is None
review = read(REVIEW)
assert review['paperIds'] == ['P19', 'P20']
assert review['mathematicalScopeReviewCompleted'] and review['pureMathematicsOnly']
assert not review['nativeCodeChanged'] and not review['nativeCodeExecuted']
assert not review['fullPaperImplementedOrProved'] and not review['actualMD4SamplingLawProved']
assert not review['actualPaperOptimizedAverageProved'] and not review['completeR104b4']
verify(review['componentReceipts'])
sources, axioms, name_receipts, evidence, prerequisite_pins = {}, {}, {}, {}, {}
reserved, configuration = None, None
for path in review['componentReceipts']:
    component = read(path)
    assert component['passed'] and component['pureMathematicsOnly'] and not component['completeGoal']
    for field, pins in component.items():
        if field.endswith('Sha256') and isinstance(pins, dict):
            verify(pins)
    component_sources = component['sourceSha256'] | component.get('prerequisiteSourceSha256', {})
    for source, expected in component_sources.items():
        assert source not in sources or sources[source] == expected
        sources[source] = expected
    evidence.update(component['sourceCheckEvidenceSha256'])
    prerequisite_pins.update(component.get('parentReceiptSha256', {}))
    if reserved is None:
        reserved, configuration = component['reservedSourceSha256'], component['toolchainConfigurationSha256']
    assert reserved == component['reservedSourceSha256']
    assert configuration == component['toolchainConfigurationSha256']
    for name, dependencies in component['axiomDependencies'].items():
        assert set(dependencies) <= STANDARD_AXIOMS, (name, dependencies)
        assert name not in axioms or axioms[name] == dependencies
        axioms[name] = dependencies
        name_receipts.setdefault(name, []).append(path)
assert len(axioms) == review['checkedReceiptUnionNames'] == 2817
assert len(review['componentReceipts']) == 12
for component, fields in {
    'md4-paper': ['completeW1SourceAndNameCheck'],
    'md4-paper124': ['completeW2', 'correctedPaper124CollisionProved'],
    'md4-complete-schedule': ['completeW3', 'completeMeasuredSourceRefinementProved',
        'completeWrongOrNoResultEventEmpty', 'completeAllFailedAttemptsAndFallbackPriced'],
    'md4-paper-laws': ['conditionalPaperLawsProved', 'finiteWeightedTailIdentityProved',
        'finiteExpectedAdditionalTrialBoundProved', 'conditionalExpectedPaperWorkProved'],
}.items():
    data = read('docs/benchmarks/' + component + '-source-checkpoint.json')
    assert all(data[field] for field in fields)

# All roots are selected from the accepted mathematical sources, never the
# repository's global challenge inventory or protected delegated drafts.
roots = sorted(Path(path).stem for path in sources if not Path(path).stem.startswith('Audit'))
order, graph = dependency_order(roots)
assert 'SubgroupHost57' not in order
assert all('lean/' + module + '.lean' in sources for module in order)
verify(sources)
assert len(reserved) == 6

declarations = {}
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b', re.M)
for path in sources:
    if Path(path).stem.startswith('Audit'):
        continue
    raw = (ROOT / path).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespace, = NAMESPACE.findall(masked)
    for match in THEOREM.finditer(masked):
        name = namespace + '.' + match.group(1)
        if name not in axioms:
            continue
        following = boundary.search(masked, match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        assert name not in declarations
        declarations[name] = dict(name=name, source=path, sourceSha256=sources[path],
            line=raw.count('\n', 0, match.start()) + 1, exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest(), checkedByReceipts=name_receipts[name])
assert set(declarations) == set(axioms)

bundles = review['resultBundles']
assert len(bundles) == len({row['id'] for row in bundles}) == review['resultBundleCount'] == 29
bundle_ids = {row['id'] for row in bundles}
for bundle in bundles:
    assert bundle['paperId'] in review['paperIds']
    assert all(bundle[key] for key in ['claim', 'domain', 'law', 'costUnits', 'boundary', 'primaryLocations'])
    assert len(bundle['theoremNames']) == len(set(bundle['theoremNames']))
    assert bundle['exactDeclarations'] == [declarations[name] for name in bundle['theoremNames']]
mapped = {name for bundle in bundles for name in bundle['theoremNames']}
assert len(mapped) == 109
assert 'Cryptopals.MD4ExecutableSource55.source_program_succeeds_with_path_and_shields' in mapped
assert not any(name.endswith(('.source_through_b5_checked', '.source_through_a6_checked',
    '.source_through_d6_checked', '.source_trials_preserve_first_round_and_c6')) for name in mapped)
assert [row['paperId'] for row in review['papers']] == review['paperIds']
for row in review['papers']:
    assert set(row['bundleIds']) == {bundle['id'] for bundle in bundles if bundle['paperId'] == row['paperId']}
    assert row['sections'] and row['outsideAdoptedScope']
assert [row['table'] for row in review['publishedChapterTableMap']] == list(range(1, 22))
for row in review['publishedChapterTableMap']:
    assert row['resultBundleIds'] and set(row['resultBundleIds']) <= bundle_ids
assert len(review['primaryVersions']) == 5
for row in review['primaryVersions']:
    assert row['url'].startswith('https://') and row['reviewMode']
    if row['id'] in ('naito-english-summary', 'naito-published-chapter'):
        assert row['rawPdfSha256'] is None
errata = review['errataDispositions']
assert len(errata) == len({row['id'] for row in errata}) == 14
for row in errata:
    assert row['primaryOccurrence'] and row['correction']
    assert row['resultBundleIds'] and set(row['resultBundleIds']) <= bundle_ids
assert {row['id'] for row in errata if row['classification'] == 'unresolved-layout-or-transcription'} == {
    'P20-T1', 'P20-T2', 'P20-T3', 'P20-T4'}
laws = review['probabilityAndWorkLaws']
assert len(laws) == 5
for row in laws:
    assert row['event'] and row['premise'] and row['exhaustion']
    assert set(row['bundles']) <= bundle_ids
assert laws[1]['trials'] == 4282 and laws[2]['trials'] == [309, 2**19]
assert laws[-1]['wholeBound'] == '0 <= 2^-128'

paper_text = (ROOT / 'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins = {}
for paper in review['paperIds']:
    scope, = re.findall(r'^### ' + paper + r' [^\n]*\n.*?(?=^### |^## |\Z)', paper_text, re.M | re.S)
    scope_pins[paper] = sha256(scope.encode()).hexdigest()
retained = [REVIEW, BASE + 'prepare_md4_scope_review.py', BASE + 'checkpoint_paper_scope_p19_p20.py',
    'docs/PAPER_SCOPE_P19_P20_WORK.md', 'docs/MD4_PRIMARY_VERSION_REVIEW.md',
    *review['primaryReviewEvidence']]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    paperIds=review['paperIds'], papers=review['papers'], primaryVersions=review['primaryVersions'],
    resultBundleCount=29, mappedExactEndpointCount=109,
    resultBundles=[dict(**row, mathematicalScopeAccepted=True) for row in bundles],
    publishedChapterTableMap=review['publishedChapterTableMap'], errataDispositions=errata,
    probabilityAndWorkLaws=laws, sourceCorrespondenceRule=review['sourceCorrespondenceRule'],
    sourceSha256=sources, projectImportGraph=graph, projectSourceClosure=len(order),
    componentReceiptSha256=review['componentReceipts'], parentReceiptSha256=prerequisite_pins,
    sourceCheckEvidenceSha256=evidence,
    theoremNames=sorted(axioms), checkedReceiptUnionNames=2817, axiomDependencies=axioms,
    standardAxiomAuditPassed=True, exactComponentQueriesReused=True,
    freshJoined2817Query=False, freshCombinedSourceBuild=False,
    retainedEvidenceSha256={path: digest(path) for path in retained}, scopeTextSha256=scope_pins,
    reservedSourceSha256=reserved, toolchainConfigurationSha256=configuration,
    corrected124ConditionCollisionProved=True, completeSourceFailureEventEmpty=True,
    completeWordStepScheduleProved=True, perAttemptUnitStepCap=70785455,
    conditionalTrialLawsAndExpectedWorkProved=True,
    actualMD4SamplingLawProved=False, actualPaperOptimizedAverageProved=False,
    fullPaperImplementedOrProved=False, completeW4=True, completeW5=True, completeR104b4=True,
    completeR104b=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
    nativeCodeChanged=False, nativeCodeExecuted=False, allHostRecoveryBudgetsDischarged=False,
    nextExecutionTask='R10.4b.5', nextExecutionRound='R10.4b',
    sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc', 'sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', papers=2, bundles=29,
    mappedEndpoints=109, checkedReceiptUnionNames=2817, freshJoinedQuery=False,
    completeR104b4=True, completeGoal=False)))

"""Accept the reviewed P16-P18 subsets against source and joined exact-name evidence."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/paper-scope-p16-p18.json'
REVIEW = BASE + 'paper-scope-p16-p18-review.json'
JOINED = 'docs/benchmarks/collision-dynamic-source-checkpoint.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
assert read(BASE + 'controller-wip.json')['liveOwnedProcess'] is None
joined = read(JOINED)
assert joined['passed'] and joined['completeFD3'] and joined['mathematicalFD4Costs']
assert joined['conditionalWhole128BitGuaranteeProved'] and not joined['newFastNumericTailAssumption']
assert not joined['nominalQuantumCompletionLawClaimed'] and not joined['completeGoal']
for field in ['sourceSha256', 'prerequisiteSourceSha256', 'fullWorkSourceSha256',
              'sourceCheckEvidenceSha256', 'developmentEvidenceSha256', 'retainedEvidenceSha256',
              'parentReceiptSha256', 'reservedSourceSha256', 'toolchainConfigurationSha256']:
    verify(joined[field])
known = joined['sourceSha256'] | joined['prerequisiteSourceSha256']
names = joined['fullWorkTheoremNames']
assert len(names) == len(set(names)) == 597
assert set(joined['axiomDependencies']) == set(names)
order, graph = dependency_order(joined['fullWorkModules'])
assert 'SubgroupHost57' not in order
records, evidence, source_pins = {}, {}, {}
for module in order:
    path = 'lean/' + module + '.lean'
    assert path in known and digest(path) == known[path], path
    source_pins[path] = known[path]
    record_path = BASE + 'paper-p1-p15-source/' + module + '.json'
    record = records[module] = read(record_path)
    assert record['exitCode'] == record['diagnosticLines'] == 0, module
    assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == known[path]
    # Earlier thin source records predate dependency snapshots. Their source
    # hashes and current import closure are pinned by the component receipts.
    if 'projectDependencySha256' in record:
        verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    for entry in [record_path, record_path[:-5] + '.log']:
        evidence[entry] = digest(entry)

review = read(REVIEW)
assert review['paperIds'] == ['P16', 'P17', 'P18']
assert review['mathematicalScopeReviewCompleted'] and not review['nativeCodeExecuted']
assert len(review['papers']) == 3 and len(review['resultBundles']) == 19
for paper, expected in zip(review['papers'], review['paperIds'], strict=True):
    assert paper['paperId'] == expected
    assert paper['primaryVersion'] and paper['sections'] and paper['outsideAdoptedScope']
    assert paper['primaryUrl'].startswith('https://')
bundles = []
for bundle in review['resultBundles']:
    assert bundle['paperId'] in review['paperIds']
    assert all(bundle[key] for key in ['claim', 'domain', 'law', 'costUnits', 'boundary', 'modules'])
    selected, declarations = [], []
    for module in bundle['modules']:
        assert module in joined['fullWorkModules']
        source_path = 'lean/' + module + '.lean'
        source = (ROOT / source_path).read_text(encoding='utf8')
        namespaces = re.findall(r'^namespace (\S+)', source, re.M)
        assert len(namespaces) == 1
        namespace = namespaces[0]
        for match in re.finditer(r'^theorem (\w+)\b', source, re.M):
            name = namespace + '.' + match.group(1)
            if name not in names:
                continue
            start, end = match.start(), source.index(':=', match.end())
            statement = source[start:end].rstrip()
            selected.append(name)
            declarations.append(dict(name=name, source=source_path, sourceSha256=known[source_path],
                exactDeclaration=statement, declarationSha256=sha256(statement.encode('utf8')).hexdigest()))
    assert selected and len(selected) == len(set(selected))
    bundles.append(dict(**bundle, theoremNames=selected, exactDeclarations=declarations,
        checkedByJoinedQuery='AuditCollisionDynamicComplete', mathematicalScopeAccepted=True))
assert len({bundle['id'] for bundle in bundles}) == 19
assert review['offlineFailureAllocation'] == '1023 * 2^-138'
assert review['onlineFailureAllocation'] == '2^-138'
assert review['wholeWrongOrNoneBound'] == '2^-128'
assert review['calibrationUsed'] is False and review['concreteAESLawProved'] is False
assert review['nominalFastCompletionLawClaimed'] is False
assert read('docs/benchmarks/collision-paper-errata-source-checkpoint.json')['confirmedErrata'] == ['P17-E1', 'P17-E2']

paper_text = (ROOT / 'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins = {}
for paper in review['paperIds']:
    scope, = re.findall(r'^### ' + paper + r' [^\n]*\n.*?(?=^### |^## |\Z)', paper_text, re.M | re.S)
    scope_pins[paper] = sha256(scope.encode('utf8')).hexdigest()
retained = [REVIEW, BASE + 'checkpoint_paper_scope_p16_p18.py',
            'docs/PAPER_SCOPE_P16_P18_WORK.md', 'docs/COLLISION_PROBABILITY_NATIVE_HANDOFF.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    paperIds=review['paperIds'], primaryVersions=review['papers'], resultBundles=bundles,
    resultBundleCount=19, theoremNames=names, theorems=597, rootModules=joined['fullWorkModules'],
    rootModuleCount=50, projectSourceClosure=len(order), projectImportGraph=graph,
    sourceSha256=source_pins, reusedExactHashSourceChecks=records, sourceEvidenceSha256=evidence,
    joinedExactNameQueryReceipt=JOINED, componentReceiptSha256={JOINED: digest(JOINED), **joined['parentReceiptSha256']},
    axiomDependencies=joined['axiomDependencies'], scopeTextSha256=scope_pins,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    probabilityAndLawBoundary=review['probabilityAndLawBoundary'],
    confirmedErrata=['P17-E1', 'P17-E2'], concreteAESLawProved=False,
    nominalFastCompletionLawClaimed=False, dynamicWholeConditionalBoundProved=True,
    reservedSourceSha256=joined['reservedSourceSha256'],
    toolchainConfigurationSha256=joined['toolchainConfigurationSha256'],
    fullP16P18ConstructionAcceptance=True, completeR104b3=True, completeR104b=False,
    completeFD1=True, completeFD2=True, completeFD3=True, completeFD4=True,
    completeA6e2=False, completeMathematics=False, completeGoal=False,
    nativeCodeChanged=False, nativeCodeExecuted=False, allHostRecoveryBudgetsDischarged=False,
    freshJoinedExactNameQuery=True, freshCombinedSourceBuild=False,
    nextExecutionTask='R10.4b.4', nextExecutionRound='R10.4b',
    sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc', 'sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', papers=3, bundles=19,
    exactNames=597, rootModules=50, completeR104b3=True, completeGoal=False)))

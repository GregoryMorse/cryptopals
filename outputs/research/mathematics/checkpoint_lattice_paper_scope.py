"""Check fresh signature/lattice evidence and accept the exact five-paper scope."""
from datetime import UTC, datetime
from hashlib import sha256
import copy
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'lattice-paper-source/'
COMPONENT = 'docs/benchmarks/lattice-paper-source-checkpoint.json'
TARGET = 'docs/benchmarks/paper-scope-p32-p36.json'
sys.path.insert(0, str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


def save_or_compare(path, value):
    if mode == 'finish':
        (ROOT/path).write_text(json.dumps(value, indent=2)+'\n', encoding='utf8')
    else:
        saved = read(path)
        value['recordedAtUtc'] = saved['recordedAtUtc']
        assert value == saved, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan_path = BASE+'lattice-paper-scope-plan.json'
plan = read(plan_path)
assert plan['pureMathematicsOnly'] and not plan['completeGoal']
assert plan['paperIds'] == ['P32','P33','P34','P35','P36']
assert plan['expectedBundleCounts'] == {'P32':7,'P33':1,'P34':6,'P35':1,'P36':14}
verify(plan['selectedSourceSha256'])
verify(plan['baselineReceiptSha256'])
assert plan['protectedSourceSha256'] == state['protectedSourceSha256']
baseline_sources, baseline_axioms, provenance = {}, {}, {}
for path in plan['baselineReceiptSha256']:
    evidence = read(path)
    assert evidence['passed']
    for source, expected in evidence['sourceSha256'].items():
        assert source not in baseline_sources or baseline_sources[source] == expected
        baseline_sources[source] = expected
    for name, used in evidence['axiomDependencies'].items():
        assert set(used) <= ALLOWED_AXIOMS
        assert name not in baseline_axioms or set(baseline_axioms[name]) == set(used)
        baseline_axioms[name] = sorted(used)
        provenance.setdefault(name, []).append(path)
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 1138
assert sorted(set(plan['theoremNames'])-baseline_axioms.keys()) == plan['requiredFreshNameQuery']
assert len(plan['requiredFreshNameQuery']) == 99
fresh_modules = ['BiasedECDSAHostBasis62','ConcreteDuplicateRSA61','ConcreteLll62Extractor',
    'ConcreteLll62PublicCheck','DuplicateRSA61TrialPrime','DuplicateSignatureDomain61',
    'LatticeProbabilityBoundary62', 'DuplicateSignatureRSAAllResidues61']
assert set(plan['requiredFreshSourceModules']) == set(fresh_modules)
records, memories, evidence_pins = {}, {}, {}
for module in [*fresh_modules, 'AuditLatticePaperScope']:
    record = records[module] = read(WORK+module+'.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    source = 'lean/'+module+'.lean'
    assert digest(source) == record['sourceSha256'] == digest(WORK+module+'.lean.txt')
    verify(record['projectDependencySha256'])
    for path, expected in record['projectDependencySha256'].items():
        if path != source or module != 'AuditLatticePaperScope':
            assert plan['selectedSourceSha256'][path] == expected, path
    if module != 'AuditLatticePaperScope':
        assert record['diagnosticLines'] == 0
    candidates = []
    for cap in [2048,3072,4096,6144]:
        path = WORK+module+'-windows-memory-'+str(cap)+'.json'
        if (ROOT/path).is_file():
            memory = read(path)
            if memory['exitCode'] == 0:
                candidates.append((path,memory))
    assert len(candidates) == 1, (module,candidates)
    path, memory = candidates[0]
    assert memory['internalMemoryCapMiB'] == 2048
    assert memory['peakJobMemoryMiB'] <= memory['windowsJobMemoryCapMiB']+4
    memories[module] = memory
    for file in [WORK+module+'.json',WORK+module+'.log',WORK+module+'.lean.txt',path]:
        evidence_pins[file] = digest(file)
query = (ROOT/(WORK+'AuditLatticePaperScope.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(query)
assert [name for name,_ in found] == plan['requiredFreshNameQuery']
assert not DEPENDENCIES.sub('', query).strip()
axioms = {}
for name,raw in found:
    used = {v.strip() for v in raw.split(',') if v.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
new_names = [name for name in axioms if name.startswith(('Cryptopals.DuplicateSignatureDomain61.',
    'Cryptopals.DuplicateSignatureRSAAllResidues61.',
    'Cryptopals.LatticeProbabilityBoundary62.'))]
assert len(new_names) == 16
fresh_sources = {'lean/'+module+'.lean' for module in fresh_modules}
for path,expected in plan['selectedSourceSha256'].items():
    assert path not in state['protectedSourceSha256']
    if path not in fresh_sources:
        assert baseline_sources[path] == expected, path
    code = without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b', code),path
    module = path[5:-5]
    actual = [m for m in re.findall(r'^(?:public )?import ([\w.]+)',code,re.M)
        if (ROOT/('lean/'+m.replace('.', '/')+'.lean')).is_file()]
    assert actual == plan['importGraph'][module]
    assert all(child in plan['importGraph'] for child in actual)
development = {p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'lattice-paper-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
review_path = plan['primaryReview']
assert digest(review_path) == plan['primaryReviewSha256']
primary = read(review_path)
assert primary['temporaryPrimaryAndRenderedEvidenceRemoved']
assert not (ROOT/'tmp/pdfs/lattice-scope-review-20261115').exists()
assert primary['confirmedNewPaperErrata'] == []
assert not primary['unprovedFreshDataPopulationLawIntroduced']
verify({primary['P36']['review']:primary['P36']['reviewSha256']})
retained = [plan_path, review_path, BASE+'prepare_lattice_paper_scope.py',
    BASE+'run_lattice_paper_source.py', BASE+'run_lattice_paper_with_os_cap.py',
    BASE+'checkpoint_lattice_paper_scope.py', 'docs/LATTICE_SIGNATURE_PAPER_SCOPE_WORK.md',
    'docs/LATTICE_SIGNATURE_PAPER_ACCEPTANCE.md']
sources = dict(plan['selectedSourceSha256'])
sources['lean/AuditLatticePaperScope.lean'] = digest('lean/AuditLatticePaperScope.lean')
component = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, theoremNames=plan['requiredFreshNameQuery'], checkedExactNames=99,
    newTheoremNames=new_names, newlyProvedExactNames=16, sourceModules=fresh_modules,
    sourceSha256=sources, axiomDependencies=axioms, sourceChecks=records,
    windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence_pins,
    developmentEvidenceSha256=development,
    retainedEvidenceSha256={path:digest(path) for path in retained},
    baselineReceiptSha256=plan['baselineReceiptSha256'],
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in fresh_modules),3),
    finalExactNameQueryCompilerSeconds=records['AuditLatticePaperScope']['compilerSeconds'],
    actualReplacementPointOrdersProved=True, actualCanonicalPublicCheckSourceClosed=True,
    generalAllResidueLcmKeyValidityProved=True,
    probabilityComparisonOnly=True, freshDataRecoveryPopulationLawProved=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    toolchainConfigurationSha256={p:digest(p) for p in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeP32D1=True, completeP32D2=True, completeR104c3=False, completeMathematics=False, completeGoal=False)
save_or_compare(COMPONENT, component)
all_axioms = {**baseline_axioms, **axioms}
for name in axioms:
    provenance[name] = [COMPONENT]
bundles = copy.deepcopy(plan['resultBundles'])
for row in bundles:
    assert [d['name'] for d in row['exactDeclarations']] == row['theoremNames']
    for declaration in row['exactDeclarations']:
        name,path = declaration['name'],declaration['source']
        raw = (ROOT/path).read_text(encoding='utf8')
        block = declaration['exactDeclarationBlock']
        assert block in raw and digest(path) == declaration['sourceSha256']
        assert raw[:raw.index(block)].count('\n')+1 == declaration['line']
        assert sha256(block.encode()).hexdigest() == declaration['declarationBlockSha256']
        assert name in all_axioms
        declaration['axiomDependencies'] = all_axioms[name]
        declaration['checkedByReceipts'] = provenance[name]
    row['mathematicalScopeAccepted'] = True
expected = {f'{paper}-{i:02}' for paper,count in plan['expectedBundleCounts'].items() for i in range(1,count+1)}
assert len(bundles) == 29 and {row['id'] for row in bundles} == expected
assert sorted({name for row in bundles for name in row['theoremNames']}) == plan['theoremNames']
assert {row['paperId'] for row in bundles if not row['formalPaperTheoremTransferred']} == {'P33','P35'}
paper_text = (ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
sections = {}
for paper in plan['paperIds']:
    match, = re.finditer(r'^### '+paper+r' [^\n]*\n.*?(?=^### P\d|^## |\Z)',paper_text,re.M|re.S)
    sections[paper] = sha256(match.group().encode()).hexdigest()
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, paperIds=plan['paperIds'], resultBundles=bundles,
    resultBundleCount=29, theoremNames=plan['theoremNames'], checkedExactNames=1138,
    rootModules=plan['rootModules'], sourceSha256=plan['selectedSourceSha256'],
    importGraph=plan['importGraph'], axiomDependencies={name:all_axioms[name] for name in plan['theoremNames']},
    sourceNameProvenance={name:provenance[name] for name in plan['theoremNames']},
    componentReceipts={**plan['baselineReceiptSha256'],COMPONENT:digest(COMPONENT)},
    paperSectionSha256=sections, primaryReview=review_path, primaryReviewSha256=digest(review_path),
    retainedEvidenceSha256={path:digest(path) for path in retained},
    sourceCheckEvidenceSha256=evidence_pins, reservedSourceSha256=state['protectedSourceSha256'],
    allRequiredScopedResultsAccepted=True, fullPapersImplementedOrProved=False,
    fullLllParameterTheoryAccepted=True, actualFixedReadoutAccepted=True,
    generalFiniteDomainReadoutAccepted=True, freshDataRecoveryPopulationLawProved=False,
    paperP35ProbabilityTheoremTransferred=False, newPaperErratumAsserted=False,
    freshSourceNameComponent={COMPONENT:dict(freshQueries=99,newTheorems=16,sourceModules=8)},
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    completeR104c3=True, completeR104c=False, completeMathematics=False, completeGoal=False,
    nextTask='R10.4c.4')
save_or_compare(TARGET,receipt)
print(json.dumps(dict(passed=True, verified=mode=='verify', paperIds=5, resultBundles=29,
    mappedExactNames=1138, freshQueriedNames=99, newTheorems=16, completeR104c3=True, completeGoal=False)))

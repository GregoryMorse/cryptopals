"""Verify the scoped source/name audit without accepting the open P29 repair."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'curve-paper-source/'
TARGET = 'docs/benchmarks/curve-paper-scope-audit-checkpoint.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish','verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE+'curve-paper-name-audit-plan.json')
review = read(BASE+'paper-scope-p28-p30a-review.json')
assert plan['modules'] == ['SEAElkiesVeluInvariantDifferential','SEAElkiesVeluInvariantDifferentialActual']
assert plan['theoremNames'] == review['theoremNames']
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 412
assert len(plan['rootModules']) == 70
assert len(review['resultBundles']) == review['resultBundleCount'] == 26
assert review['paperIds'] == ['P28','P29','P30','P30a']
assert not review['completeR104c2'] and not review['completeGoal']
assert review['requiredMathematicalRepairs'] == ['P29-R1']
verify(plan['sourceSha256'])
verify(plan['baselineReceiptSha256'])
assert not set(plan['sourceSha256']).intersection(state['protectedSourceSha256'])
known = {}
for path in plan['baselineReceiptSha256']:
    source_receipt = read(path)
    assert source_receipt['passed']
    for key in ['sourceSha256','prerequisiteSourceSha256']:
        for source,expected in source_receipt.get(key,{}).items():
            known.setdefault(source,set()).add(expected)
assert all(expected in known[path] for path,expected in plan['selectedPrerequisiteSourceSha256'].items())
records, memories, evidence = {}, {}, {}
for module in [*plan['modules'],*plan['auditModules']]:
    path = WORK+module+'.json'
    record = records[module] = read(path)
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == plan['sourceSha256']['lean/'+module+'.lean']
    assert record['memoryCapMiB'] in (2048,3072) and record['explicitImportClosure']
    if record['memoryCapMiB'] != 2048:
        prior = [read(p.relative_to(ROOT).as_posix()) for p in
            (ROOT/(BASE+'curve-paper-development')).glob(module+'-*.json')
            if 'windows-memory' not in p.name]
        assert any(old['sourceSha256'] == record['sourceSha256'] and old['memoryCapMiB'] == 2048
            and old['exitCode'] != 0 for old in prior), 'Larger internal cap lacks exact-source failure'
    assert all(plan['sourceSha256'][p] == h for p,h in record['projectDependencySha256'].items())
    assert plan['sourceSha256']['lean/'+module+'.lean'] == record['sourceSha256']
    if module in plan['modules']:
        assert record['diagnosticLines'] == 0
        assert not (ROOT/(WORK+module+'.log')).read_text(encoding='utf8').strip()
    memory_path = WORK+module+'-windows-memory-6144.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == 6144
    assert memory['peakJobMemoryMiB'] < 6148
    for file in [path,WORK+module+'.log',memory_path]:
        evidence[file] = digest(file)
axioms = {}
for name,proofs in plan['reusedNameEvidence'].items():
    for proof in proofs:
        used = read(proof['receipt'])['axiomDependencies'][name]
        assert used == proof['axioms'] and set(used) <= ALLOWED_AXIOMS
    axioms[name] = sorted(proofs[0]['axioms'])
for batch in plan['queryBatches']:
    log = (ROOT/(WORK+batch['module']+'.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name,_ in found] == batch['theoremNames']
    assert not DEPENDENCIES.sub('',log).strip()
    for name,raw in found:
        used = {part.strip() for part in raw.split(',') if part.strip()}
        assert used <= ALLOWED_AXIOMS and name not in axioms
        axioms[name] = sorted(used)
assert sorted(axioms) == plan['theoremNames']
mapped = set()
for row in review['resultBundles']:
    assert row['paperId'] in review['paperIds']
    assert all(row[key] for key in ['primaryLocations','claim','domain','law','costUnits','boundary'])
    assert [entry['name'] for entry in row['exactDeclarations']] == row['theoremNames']
    for entry in row['exactDeclarations']:
        name,path = entry['name'],entry['source']
        raw = (ROOT/path).read_text(encoding='utf8'); block = entry['exactDeclarationBlock']
        assert name in axioms and block in raw
        assert entry['sourceSha256'] == plan['sourceSha256'][path]
        assert raw[:raw.index(block)].count('\n')+1 == entry['line']
        assert sha256(block.encode()).hexdigest() == entry['declarationBlockSha256']
        mapped.add(name)
assert sorted(mapped) == plan['theoremNames']
primary = read(review['primaryReview'])
assert primary['newRequiredMathematicalRepair']['id'] == 'P29-R1'
assert primary['temporaryPrimaryAndRenderedEvidenceRemoved']
assert all(not (ROOT/path).exists() for path in primary['removedEvidenceSha256'])
assert digest(review['literatureComparison']) == review['literatureComparisonSha256']
finite = read(BASE+'projective-parity-finite-cases.json')
assert finite['passed'] and finite['totalInvertibleMatrices'] == 41952
assert finite['sourceSha256'] == digest(BASE+'check_projective_parity_cases.py')
assert finite['coordinateSourceSha256'] == digest('lean/SEAPrimeProjectiveLines.lean')
assert not finite['generalLeanTheoremProved'] and not finite['modularFiberFactorizationProved']
development = {p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'curve-paper-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
lower = {}
for cap in [2048,3072]:
    path = WORK+'SEAElkiesVeluInvariantDifferential-windows-memory-'+str(cap)+'.json'
    failure = lower[path] = read(path)
    assert failure['exitCode'] != 0 and failure['peakJobMemoryMiB'] >= cap-1
    evidence[path] = digest(path)
initial = read(BASE+'curve-paper-initial-query-plan.json')
failed_query = read(WORK+initial['auditModule']+'.json')
assert failed_query['exitCode'] != 0
assert 'missing data file for module Mathlib.FieldTheory.RatFunc.Luroth' in (ROOT/(WORK+initial['auditModule']+'.log')).read_text(encoding='utf8')
for suffix in ['.json','.log','-windows-memory-6144.json']:
    path = WORK+initial['auditModule']+suffix
    evidence[path] = digest(path)
retained = [BASE+p for p in ['curve-paper-name-audit-plan.json','paper-scope-p28-p30a-review.json',
    'curve-paper-initial-query-plan.json',
    'curve-paper-initial-split-plan.json','check_projective_parity_cases.py','projective-parity-finite-cases.json',
    'curve-primary-formula-review.json','prepare_curve_paper_scope.py','run_curve_paper_source.py',
    'run_curve_paper_with_os_cap.py','checkpoint_curve_paper_scope.py']]+['docs/CURVE_PAPER_SCOPE_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    checkedExactNames=412,theoremNames=plan['theoremNames'],axiomDependencies=axioms,
    paperIds=review['paperIds'],resultBundles=review['resultBundles'],resultBundleCount=26,
    sourceModules=plan['modules'],sourceSha256=plan['sourceSha256'],importGraph=plan['graph'],
    selectedPrerequisiteSourceSha256=plan['selectedPrerequisiteSourceSha256'],
    baselineReceiptSha256=plan['baselineReceiptSha256'],sourceChecks=records,windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=evidence,lowerCapFailureEvidence=lower,developmentEvidenceSha256=development,
    retainedEvidenceSha256={path:digest(path) for path in retained},
    freshLiteralNameQuery=True,freshCombinedSourceBuild=False,
    queryBatches=plan['queryBatches'],reusedNameEvidence=plan['reusedNameEvidence'],
    freshQueriedNames=sum(len(b['theoremNames']) for b in plan['queryBatches']),
    reusedExactNames=len(plan['reusedNameEvidence']),
    queryStrategy='Four disjoint module-preserving queries for all uncovered names; existing exact-name evidence is reused by receipt hash. Together they cover every mapped name.',
    retainedFailedJoinedQuery='Existing private external data file was omitted by mixed public import setups; the runner now explicitly supplies existing private data. Failed query and initial plan are retained.',
    unacceptedAuditModules=['AuditCurvePaperScope'],
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']),3),
    finalNameQueryCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['auditModules']),3),
    sourceRefreshScope='Two existing differential modules lacked accepted selected source pins; every other selected local dependency reuses an accepted exact-hash check.',
    memoryPolicy='Lean -M2048 except any query with its own retained exact-source interpreter failure before -M3072. First differential source has exact 2048/3072 MiB OS failures; its consumer contains that import. OS 6144 MiB provides measured query headroom; internal and OS budgets are distinct.',
    mathematicalScopeAccepted=False,requiredMathematicalRepairs=['P29-R1'],
    scope='Source/name evidence for the explicit matrix. It does not prove Proposition 6.3, accept any unproved paper subset, or replace the final fresh combined source build.',
    completeScopeSourceNameAudit=True,completeR104c2=False,completeMathematics=False,completeGoal=False,
    nextMathematicalAction='R10.4c.2/O1/P29-R1.1',
    nativeCodeChanged=False,nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],toolchainConfigurationSha256={path:digest(path)
        for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']})
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET); receipt['recordedAtUtc'] = saved['recordedAtUtc']; assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=412,refreshedSources=2,
    requiredRepair='P29-R1',completeR104c2=False,completeGoal=False)))

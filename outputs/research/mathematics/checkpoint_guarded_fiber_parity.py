"""Accept the actual guarded-fiber factor parity consumer; keep four-paper acceptance separate."""
from datetime import datetime, UTC
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'guarded-fiber-parity-source/'
TARGET = 'docs/benchmarks/guarded-fiber-factor-parity-proofs.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, THEOREM, NAMESPACE, without_comments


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
plan = read(BASE+'guarded-fiber-parity-audit-plan.json')
assert len(plan['modules']) == 2
records,memories,evidence,names,sources = {},{},{},[],{}
for module in [*plan['modules'],plan['auditModule']]:
    record = records[module] = read(WORK+module+'.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == (2048 if module == 'NormalizedFactorCycleCount' else 3072)
    verify(record['projectDependencySha256'])
    for path,expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected
        sources[path] = expected
    assert digest('lean/'+module+'.lean') == record['sourceSha256']
    assert digest(WORK+module+'.lean.txt') == record['sourceSha256']
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        code = without_comments((ROOT/('lean/'+module+'.lean')).read_text(encoding='utf8'))
        namespace, = NAMESPACE.findall(code)
        names.extend(namespace+'.'+match.group(1) for match in THEOREM.finditer(code))
    cap = 6144
    memory = memories[module] = read(WORK+module+'-windows-memory-'+str(cap)+'.json')
    assert memory['exitCode'] == 0 and memory['peakJobMemoryMiB'] < cap+4
    for suffix in ['.json','.log','.lean.txt','-windows-memory-'+str(cap)+'.json']:
        path = WORK+module+suffix
        evidence[path] = digest(path)
assert names == plan['theoremNames'] and len(names) == len(set(names)) == 4
query = (ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(query)
assert [name for name,_ in found] == names and not DEPENDENCIES.sub('',query).strip()
axioms = {}
for name,raw in found:
    used = {x.strip() for x in raw.split(',') if x.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
for path in sources:
    code = without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',code),path
assert not set(sources).intersection(state['protectedSourceSha256'])
baselines = ['docs/benchmarks/mathematics-first-proofs.json','docs/benchmarks/curve-paper-scope-audit-checkpoint.json','docs/benchmarks/projective-parity-proofs.json','docs/benchmarks/frobenius-factor-count-proofs.json']
known = {}
for path in baselines:
    r = read(path); assert r['passed']
    for source,expected in r['sourceSha256'].items():
        known.setdefault(source,set()).add(expected)
new_sources = {'lean/'+m+'.lean' for m in [*plan['modules'],plan['auditModule']]}
prerequisites = {p:h for p,h in sources.items() if p not in new_sources}
assert all(h in known[p] for p,h in prerequisites.items())
development = {p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'guarded-fiber-parity-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
retained = [BASE+p for p in ['guarded-fiber-parity-audit-plan.json','run_guarded_fiber_parity_source.py',
    'run_guarded_fiber_parity_with_os_cap.py','checkpoint_guarded_fiber_parity.py']]+['docs/GUARDED_FIBER_PARITY_WORK.md']
prior = read('docs/benchmarks/projective-parity-proofs.json')
assert prior['passed'] and prior['completeR1_1'] and prior['completeCycleParityCore']
assert any('lean/ProjectiveMatrixAction.lean' in r['projectDependencySha256'] for r in records.values())
for path, failure in prior['lowerCapFailureEvidence'].items():
    assert read(path) == failure and failure['exitCode'] != 0
    evidence[path] = digest(path)
failures = [read(path) for path in development if path.endswith('.json') and 'windows-memory' not in path]
interpreter = [r for r in failures if r['module'] == 'SEAGuardedFiberParity59' and
    r['memoryCapMiB'] == 2048 and r['exitCode'] != 0 and r['importGraph'] == records['SEAGuardedFiberParity59']['importGraph']]
assert interpreter
assert any('memory_exception' in (ROOT/(path[:-5]+'.log')).read_text(encoding='utf8')
    for path in development if path.endswith('.json') and 'windows-memory' not in path
    and read(path) in interpreter)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    theoremNames=names,checkedExactNames=4,sourceModules=plan['modules'],sourceSha256=sources,
    axiomDependencies=axioms,sourceChecks=records,windowsMemoryChecks=memories,
    selectedPrerequisiteSourceSha256=prerequisites,baselineReceiptSha256={p:digest(p) for p in baselines},
    sourceCheckEvidenceSha256=evidence,developmentEvidenceSha256=development,containedImportMemoryExceptionReceiptSha256=digest('docs/benchmarks/projective-parity-proofs.json'),
    retainedEvidenceSha256={p:digest(p) for p in retained},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']),3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    generalDomains='Actual eta fiber over any prime characteristic with odd prime ell, localized coefficient-ring map and nonzero denominator norm. The source unit-check consumer derives that norm under ell+1<p. Canonical factorization and every fixed point included; no supplied correspondence, Frobenius law, factor count or determinant.',
    noSampledOrTablePremise=True,actualSourceCoordinateActionProved=True,
    completeR1_1=True,completeCycleParityCore=True,completeLocalFactorRootFacts=True,
    completeR1_2=True,completeR1_3=True,completeP29R1=True,completeR104c2=False,
    actualFactorCountIdentificationProved=True,actualGuardedFiberConsumerProved=True,
    freshLiteralNameQuery=True,freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    nativeCodeChanged=False,nativeCodeExecuted=False,
    nextMathematicalAction='R10.4c.2/O2/O3: reconcile accepted eta identities, selected exponent/precision and supported implementation-versus-paper costs, then publish four-paper acceptance.',
    reservedSourceSha256=state['protectedSourceSha256'],toolchainConfigurationSha256={p:digest(p)
        for p in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeMathematics=False,completeGoal=False)
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET);receipt['recordedAtUtc'] = saved['recordedAtUtc'];assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=4,completeR1_1=True,
    actualFactorCount=True,actualGuardedConsumer=True,completeR1_3=True,completeGoal=False)))

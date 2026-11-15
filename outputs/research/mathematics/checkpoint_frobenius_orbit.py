"""Accept complete irreducible factors versus actual Frobenius cycles; keep the guarded fiber consumer open."""
from datetime import datetime, UTC
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'frobenius-orbit-source/'
TARGET = 'docs/benchmarks/frobenius-factor-count-proofs.json'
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
plan = read(BASE+'frobenius-orbit-audit-plan.json')
assert len(plan['modules']) == 3
records,memories,evidence,names,sources = {},{},{},[],{}
for module in [*plan['modules'],plan['auditModule']]:
    record = records[module] = read(WORK+module+'.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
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
assert names == plan['theoremNames'] and len(names) == len(set(names)) == 11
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
baselines = ['docs/benchmarks/mathematics-first-proofs.json','docs/benchmarks/curve-paper-scope-audit-checkpoint.json','docs/benchmarks/projective-parity-proofs.json']
known = {}
for path in baselines:
    r = read(path); assert r['passed']
    for source,expected in r['sourceSha256'].items():
        known.setdefault(source,set()).add(expected)
new_sources = {'lean/'+m+'.lean' for m in [*plan['modules'],plan['auditModule']]}
prerequisites = {p:h for p,h in sources.items() if p not in new_sources}
assert all(h in known[p] for p,h in prerequisites.items())
development = {p.relative_to(ROOT).as_posix():digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT/(BASE+'frobenius-orbit-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
retained = [BASE+p for p in ['frobenius-orbit-audit-plan.json','run_frobenius_orbit_source.py',
    'run_frobenius_orbit_with_os_cap.py','checkpoint_frobenius_orbit.py']]+['docs/FROBENIUS_FACTOR_COUNT_WORK.md']
prior = read('docs/benchmarks/projective-parity-proofs.json')
assert prior['passed'] and prior['completeR1_1'] and prior['completeCycleParityCore']
assert any('lean/ProjectiveMatrixAction.lean' in r['projectDependencySha256'] for r in records.values())
for path, failure in prior['lowerCapFailureEvidence'].items():
    assert read(path) == failure and failure['exitCode'] != 0
    evidence[path] = digest(path)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    theoremNames=names,checkedExactNames=11,sourceModules=plan['modules'],sourceSha256=sources,
    axiomDependencies=axioms,sourceChecks=records,windowsMemoryChecks=memories,
    selectedPrerequisiteSourceSha256=prerequisites,baselineReceiptSha256={p:digest(p) for p in baselines},
    sourceCheckEvidenceSha256=evidence,developmentEvidenceSha256=development,containedImportMemoryExceptionReceiptSha256=digest('docs/benchmarks/projective-parity-proofs.json'),
    retainedEvidenceSha256={p:digest(p) for p in retained},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['modules']),3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    generalDomains='Any finite base field, any extension field, complete pairwise-coprime irreducible factor product, each factor with a root in the extension. Every full cycle including fixed points; empty product included.',
    noSampledOrTablePremise=True,actualSourceCoordinateActionProved=True,
    completeR1_1=True,completeCycleParityCore=True,completeLocalFactorRootFacts=True,
    completeR1_2=True,completeR1_3=False,completeP29R1=False,completeR104c2=False,
    actualFactorCountIdentificationProved=True,actualGuardedFiberConsumerProved=False,
    freshLiteralNameQuery=True,freshCombinedSourceBuild=False,publishedCombinedBaseline=8691,
    nativeCodeChanged=False,nativeCodeExecuted=False,
    nextMathematicalAction='P29-R1.3: construct actual guarded eta/kernel/projective equivariance, substitute the actual determinant p mod ell, and supply complete factorization premises before four-paper acceptance.',
    reservedSourceSha256=state['protectedSourceSha256'],toolchainConfigurationSha256={p:digest(p)
        for p in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeMathematics=False,completeGoal=False)
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET);receipt['recordedAtUtc'] = saved['recordedAtUtc'];assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=11,completeR1_1=True,
    oneFactorOneOrbit=True,actualFactorCount=True,completeR1_2=True,completeGoal=False)))

"""Verify the finite walk and complete shifted-search mathematical component."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'interval-walk-source/'
TARGET = 'docs/benchmarks/interval-walk-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE + 'interval-walk-audit-plan.json')
assert plan['modules'] == ['FiniteIntervalWalk','CompleteIntervalWalk']
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 20
verify(plan['sourceSha256'])
verify(plan['baselineReceiptSha256'])
assert not set(plan['sourceSha256']).intersection(state['protectedSourceSha256'])
baseline, = [read(path) for path in plan['baselineReceiptSha256']]
assert baseline['passed']
for path, expected in plan['selectedPrerequisiteSourceSha256'].items():
    assert baseline['sourceSha256'][path] == expected

records, memories, evidence = {}, {}, {}
for module in [*plan['modules'],plan['auditModule']]:
    record_path = WORK + module + '.json'
    record = records[module] = read(record_path)
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == plan['sourceSha256']['lean/'+module+'.lean']
    assert record['memoryCapMiB'] == 2048 and record['explicitImportClosure']
    assert record['freshDependencyBuild'] is False
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        assert not (ROOT/(WORK+module+'.log')).read_text(encoding='utf8').strip()
        code = without_comments((ROOT/('lean/'+module+'.lean')).read_text(encoding='utf8'))
        assert not re.search(r'\b(?:sorry|admit|axiom)\b',code)
    needed = set()
    def include(name):
        for dependency in plan['graph'][name]:
            if dependency not in needed:
                needed.add(dependency)
                include(dependency)
    include(module)
    assert {Path(path).name.split('.')[0] for path in record['importedArtifactSha256']} == needed
    for dependency in needed:
        path = 'lean/'+dependency+'.lean'
        assert record['projectDependencySha256'][path] == plan['sourceSha256'][path]
    cap = 3072 if module == 'FiniteIntervalWalk' else 4096
    memory_path = WORK+module+'-windows-memory-'+str(cap)+'.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap+4
    for path in [record_path,WORK+module+'.log',memory_path]:
        evidence[path] = digest(path)
log = (ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name,raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)

# The prior import closure strictly contains these imports and retains the
# exact 2048/3072 MiB failures, explaining the larger initial OS caps here.
memory_path = 'docs/benchmarks/group-prime-power-proofs.json'
memory_baseline = read(memory_path)
assert memory_baseline['passed'] and memory_baseline['lowerCapFailureEvidence']
external = lambda source: set(re.findall(r'^import (.+)$', (ROOT/source).read_text(encoding='utf8'), re.M))
assert external('lean/FiniteIntervalWalk.lean') == external('lean/GroupPrimePowerDigits.lean')
assert set(plan['selectedPrerequisiteSourceSha256']) <= set(memory_baseline['sourceSha256'])
development = {path.relative_to(ROOT).as_posix():digest(path.relative_to(ROOT).as_posix())
    for path in sorted((ROOT/(BASE+'interval-walk-development')).iterdir()) if path.is_file()}
assert not any(path.endswith('.setup.json') for path in development)
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
retained = [BASE+path for path in ['interval-walk-audit-plan.json',
    'run_interval_walk_source.py','run_interval_walk_with_os_cap.py','checkpoint_interval_walk.py']]
retained += ['docs/GROUP_INTERVAL_WALK_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    repairId='P25-finite-walk',checkedExactNames=20,theoremNames=plan['theoremNames'],
    axiomDependencies=axioms,sourceModules=plan['modules'],sourceSha256=plan['sourceSha256'],
    importGraph=plan['graph'],selectedPrerequisiteSourceSha256=plan['selectedPrerequisiteSourceSha256'],
    baselineReceiptSha256=plan['baselineReceiptSha256'],
    containedImportMemoryBaselineSha256={memory_path:digest(memory_path)},
    sourceCheckEvidenceSha256=evidence,sourceChecks=records,windowsMemoryChecks=memories,
    developmentEvidenceSha256=development,retainedEvidenceSha256={path:digest(path) for path in retained},
    completenessDomain='Any commutative group and deterministic jump schedule; target=g^x, lower<=x<=upper and upper-lower<orderOf(g).',
    soundnessDomain='Every returned result, including invalid or non-covering inputs.',
    wholeFailure='Empty on the stated complete-search domain, including a rejected, exhausted or zero-fuel fast path.',
    probabilityPremise=None,randomLandingLawProved=False,
    walkUpdateBound='tameFuel+wildFuel',bsgsTableProbeIterationBound='2*(floor(sqrt(upper-lower))+1)',
    excludedCostUnits=['precomputation powering','inverse arithmetic','concrete slot probes','physical time','native machine memory'],
    nativeSourceChanged=False,nativeSourceExecuted=False,freshLiteralNameQuery=True,freshCombinedSourceBuild=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    toolchainConfigurationSha256={path:digest(path) for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeK1=True,completeK2=True,completeK3=False,completeR104c1=False,
    completeMathematics=False,completeGoal=False,nextExecutionTask='R10.4c.1/C1.D4.K3')
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=20,completeK1=True,
    completeK2=True,completeR104c1=False,completeGoal=False)))

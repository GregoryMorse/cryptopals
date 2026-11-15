"""Check the targeted legacy group/curve names and two refreshed sources."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'group-curve-name-source/'
TARGET = 'docs/benchmarks/group-curve-legacy-name-checkpoint.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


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
plan = read(BASE+'group-curve-name-audit-plan.json')
assert plan['modules'] == ['Pratt58','Solution8_58']
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 47
verify(plan['sourceSha256'])
verify(plan['baselineReceiptSha256'])
baseline = read('docs/benchmarks/mathematics-first-proofs.json')
assert all(baseline['sourceSha256'][path] == expected
    for path,expected in plan['selectedPrerequisiteSourceSha256'].items())
assert not set(plan['sourceSha256']).intersection(state['protectedSourceSha256'])
records,memories,evidence = {},{},{}
for module in [*plan['modules'],plan['auditModule']]:
    path = WORK+module+'.json'
    record = records[module] = read(path)
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == plan['sourceSha256']['lean/'+module+'.lean']
    assert record['memoryCapMiB'] == 2048 and record['explicitImportClosure']
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        assert not (ROOT/(WORK+module+'.log')).read_text(encoding='utf8').strip()
    cap = 3072 if module == 'Pratt58' else 6144
    memory_path = WORK+module+'-windows-memory-'+str(cap)+'.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap+4
    for file in [path,WORK+module+'.log',memory_path]:
        evidence[file] = digest(file)
log = (ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name,raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
development = {path.relative_to(ROOT).as_posix():digest(path.relative_to(ROOT).as_posix())
    for path in sorted((ROOT/(BASE+'group-curve-name-development')).iterdir()) if path.is_file()}
assert not any(path.endswith('.setup.json') for path in development)
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
failures = {}
for module,cap in [('Pratt58',2048),('Solution8_58',3072),('Solution8_58',4096),('AuditGroupCurveLegacyScope',4096)]:
    path = WORK+module+'-windows-memory-'+str(cap)+'.json'
    record = failures[path] = read(path)
    assert record['exitCode'] != 0 and record['peakJobMemoryMiB'] >= cap-1
    evidence[path] = digest(path)
retained = [BASE+name for name in ['group-curve-name-audit-plan.json','run_group_curve_name_source.py',
    'run_group_curve_name_with_os_cap.py','checkpoint_group_curve_legacy.py']]
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    checkedExactNames=47,theoremNames=plan['theoremNames'],axiomDependencies=axioms,
    sourceModules=plan['modules'],sourceSha256=plan['sourceSha256'],importGraph=plan['graph'],
    selectedPrerequisiteSourceSha256=plan['selectedPrerequisiteSourceSha256'],
    baselineReceiptSha256=plan['baselineReceiptSha256'],sourceChecks=records,windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=evidence,lowerCapFailureEvidence=failures,developmentEvidenceSha256=development,
    retainedEvidenceSha256={path:digest(path) for path in retained},
    freshLiteralNameQuery=True,freshCombinedSourceBuild=False,sourceRefreshScope='Two original sources absent from the selected baseline; all other imported source pins match accepted mathematical evidence.',
    newTheoremDeclarations=0,newNumericalDataGenerated=False,nativeCodeChanged=False,nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],toolchainConfigurationSha256={path:digest(path)
        for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeLegacyNameEvidence=True,completeR104c1=False,completeMathematics=False,completeGoal=False)
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=47,refreshedSources=2,completeGoal=False)))

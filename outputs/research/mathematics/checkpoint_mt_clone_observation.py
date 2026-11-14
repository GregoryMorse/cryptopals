"""Retain the actual-output MT clone bridge inside the existing P3 audit card."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/'
CHECKS = WORK + 'paper-p1-p15-source/'
RECEIPT = 'docs/benchmarks/mt-clone-observation-source-checkpoint.json'
PRIOR = 'docs/benchmarks/foundational-paper-source-checkpoint.json'
MODULE = 'MTCloneObservation'
AUDIT = 'AuditMTCloneObservation'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
prior = read(PRIOR)
assert prior['passed'] and not prior['completeGoal']
verify(prior['reservedSourceSha256'])
verify(prior['toolchainConfigurationSha256'])
text = (ROOT / ('lean/' + MODULE + '.lean')).read_text(encoding='utf8')
assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', text, re.M)
names = ['Cryptopals.MTCloneObservation.' + name for name in re.findall(r'^theorem (\w+)', text, re.M)]
assert len(names) == len(set(names)) == 8
audit = 'import ' + MODULE + '\n\n' + ''.join('#print axioms ' + name + '\n' for name in names)
assert (ROOT / ('lean/' + AUDIT + '.lean')).read_text(encoding='utf8') == audit
order, graph = dependency_order([MODULE])
assert len(order) == 5 and 'SubgroupHost57' not in order
prerequisites = {'lean/' + module + '.lean': prior['sourceSha256']['lean/' + module + '.lean'] for module in order[:-1]}
verify(prerequisites)
records, budgets, evidence = {}, {}, {}
sources = {'lean/' + module + '.lean': digest('lean/' + module + '.lean') for module in [MODULE,AUDIT]}
for module in [MODULE,AUDIT]:
    record = records[module] = read(CHECKS + module + '.json')
    budget = budgets[module] = read(CHECKS + module + '-windows-memory-2048.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
    assert record['sourceSha256'] == sources['lean/' + module + '.lean']
    assert budget['exitCode'] == 0 and budget['windowsJobMemoryCapMiB'] == 2048 and budget['peakJobMemoryMiB'] < 2051
    verify({'lean/' + name + '.lean': value for name,value in record['projectDependencySha256'].items()})
    if module == MODULE:
        assert record['diagnosticLines'] == 0
        assert record['projectDependencySha256'] == {name: prerequisites['lean/' + name + '.lean'] for name in order[:-1]}
    for suffix in ('.json','.log','-windows-memory-2048.json'):
        evidence[CHECKS + module + suffix] = digest(CHECKS + module + suffix)
log = (ROOT / (CHECKS + AUDIT + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == names and not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name,raw in found:
    dependencies = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*',raw))
    assert dependencies <= ALLOWED_AXIOMS
    axioms[name] = sorted(dependencies)
helpers = [WORK + name for name in ['checkpoint_mt_clone_observation.py','run_paper_repair_source.py','run_paper_repair_with_os_cap.py']]
if mode == 'finish':
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
        for path in sorted((ROOT / WORK / 'paper-repair-development').glob('MTCloneObservation-*')) if path.is_file()}
else:
    development = read(RECEIPT)['developmentEvidenceSha256']
verify(development)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,pureMathematicsOnly=True,
    componentOnly=True,toolchain='leanprover/lean4:v4.35.0-rc3',modules=[MODULE],theorems=8,theoremNames=names,
    sourceSha256=sources,prerequisiteSourceSha256=prerequisites,sourceCompilation=records[MODULE],
    exactNameAxiomQuery=records[AUDIT],axiomDependencies=axioms,windowsMemoryEvidence=budgets,
    sourceCheckEvidenceSha256=evidence,retainedHelperSha256={path:digest(path) for path in helpers},
    developmentEvidenceSha256=development,priorReceiptSha256={PRIOR:digest(PRIOR)},
    reservedSourceSha256=prior['reservedSourceSha256'],toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
    projectImportGraph=graph,actual624GeneratedOutputs=True,allRollingStatesAndFutureCounts=True,
    assumedCapturedStatePremise=False,sourceCompilerSeconds=records[MODULE]['seconds'],
    repairsExistingPaperId='P3',repairsExistingWorkUnit='R10.4a.1',additionalRemainingRounds=0,
    repairComplete=True,completeR104a=False,completeR104a2=False,completeMathematics=False,completeGoal=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,freshCombinedSourceBuild=False,
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode == 'finish':
    (ROOT / RECEIPT).write_text(json.dumps(receipt,indent=2)+'\n',encoding='utf8')
else:
    saved = read(RECEIPT)
    for key in ('recordedAtUtc','sourceCheckpointCommit'):
        receipt[key] = saved[key]
    assert receipt == saved
print(json.dumps(dict(passed=True,verified=mode=='verify',theorems=8,prerequisites=4,
    sourceSeconds=records[MODULE]['seconds'],querySeconds=records[AUDIT]['seconds'],
    windowsMemoryCapMiB=2048,completeP3Audit=False)))

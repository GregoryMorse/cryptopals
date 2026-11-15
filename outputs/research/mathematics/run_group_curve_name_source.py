"""Refresh only finite group-curve-name sources and the exact scoped axiom query."""
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
LEAN = ROOT / 'lean'
BASE = ROOT / 'outputs/research/mathematics'
WORK = BASE / 'group-curve-name-source'
DEVELOPMENT = BASE / 'group-curve-name-development'
PLAN = json.loads((BASE / 'group-curve-name-audit-plan.json').read_text(encoding='utf8'))
MODULE = sys.argv[1]
assert MODULE in [*PLAN['modules'], PLAN['auditModule']]
TOOL = Path('C:/Users/Gregory/.elan/toolchains/leanprover--lean4---v4.35.0-rc3/bin/lean.exe')


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n', encoding='utf8')


def verify_source():
    for path, expected in PLAN['sourceSha256'].items():
        assert path != 'lean/SubgroupHost57.lean'
        assert digest(ROOT / path) == expected, path


verify_source()
STATE = BASE / 'controller-wip.json'
state = read(STATE)
assert state['liveOwnedProcess'] is None
for path, expected in PLAN['baselineReceiptSha256'].items():
    assert digest(ROOT / path) == expected, path
for path, expected in state['protectedSourceSha256'].items():
    assert digest(ROOT / path) == expected, path

previous = WORK / (MODULE + '.json')
if previous.exists():
    old = read(previous)
    if old['exitCode'] != 0:
        tag = MODULE + '-' + old['sourceSha256'][:12] + '-' + str(old['seconds']).replace('.', 'p')
        for suffix in ('.json', '.log'):
            source = WORK / (MODULE + suffix)
            if source.exists():
                (DEVELOPMENT / (tag + suffix)).write_bytes(source.read_bytes())
        if digest(LEAN / (MODULE + '.lean')) == old['sourceSha256']:
            (DEVELOPMENT / (tag + '.lean.txt')).write_bytes((LEAN / (MODULE + '.lean')).read_bytes())

setup = read(LEAN / '.lake/build/ir/SchoofTraceCRT.setup.json')
arts = dict(setup['importArts'])
for name in PLAN['order']:
    config = LEAN / '.lake/build/ir' / Path(*name.split('.')).with_suffix('.setup.json')
    if config.exists():
        arts.update(read(config)['importArts'])
for name in list(arts):
    if LEAN.joinpath(*name.split('.')).with_suffix('.lean').exists():
        arts.pop(name)
artifact_pins = {}
needed = set()
def include_dependencies(name):
    for dependency in PLAN['graph'][name]:
        if dependency not in needed:
            needed.add(dependency)
            include_dependencies(dependency)
include_dependencies(MODULE)
for name in PLAN['order']:
    if name not in needed:
        continue
    path = WORK / 'artifacts' / Path(*name.split('.')).with_suffix('.olean')
    if not path.exists():
        path = LEAN / '.lake/build/lib/lean' / Path(*name.split('.')).with_suffix('.olean')
    if not path.exists():
        path = ROOT / 'outputs/research/rc4-moment/build' / Path(*name.split('.')).with_suffix('.olean')
    assert path.is_file(), ('Missing explicit imported artifact', name)
    group = [str(path)]
    for extra in ('.server', '.private'):
        if Path(str(path) + extra).exists():
            group.append(str(path) + extra)
    arts[name] = [group]
    for value in group:
        artifact_pins[Path(value).relative_to(ROOT).as_posix()] = digest(Path(value))
setup.update(name=MODULE, importArts=arts, isModule=False)
config = WORK / (MODULE + '.setup.json')
write(config, setup)
state.update(recordedAtUtc=datetime.now(UTC).isoformat(),
    previousGoalTurnClassification='progress', currentGoalTurnClassification='progress',
    liveOwnedProcess=dict(kind='finite group-curve-name source check', module=MODULE,
        sourceSha256=PLAN['sourceSha256']['lean/' + MODULE + '.lean'], capMiB=2048))
write(STATE, state)
env = os.environ.copy()
env['LEAN_NUM_THREADS'] = '2'
env['LEAN_PATH'] = os.pathsep.join([str(WORK / 'artifacts'), str(LEAN / '.lake/build/lib/lean'),
    *map(str, sorted((LEAN / '.lake/packages').glob('*/.lake/build/lib/lean')))])
command = [str(TOOL), '-M', '2048', '-D', 'exponentiation.threshold=2048',
    str(LEAN / (MODULE + '.lean')), '--setup', str(config), '-o', str(WORK / 'artifacts' / (MODULE + '.olean'))]
print(json.dumps(dict(starting=MODULE, internalMemoryCapMiB=2048)), flush=True)
start = time.monotonic()
result = subprocess.run(command, cwd=LEAN, env=env, capture_output=True, text=True, encoding='utf8')
compiler_seconds = round(time.monotonic() - start, 3)
log = result.stdout + result.stderr
verify_source()
for path, expected in artifact_pins.items():
    assert digest(ROOT / path) == expected, ('Import artifact changed during compilation', path)
record = dict(module=MODULE, exitCode=result.returncode, memoryCapMiB=2048,
    seconds=round(time.monotonic() - start, 3), sourceSha256=PLAN['sourceSha256']['lean/' + MODULE + '.lean'],
    compilerSeconds=compiler_seconds, timingScope='seconds includes compiler and postcheck; compilerSeconds isolates the child compiler',
    sourceStableDuringCompilation=True, projectDependencySha256=PLAN['sourceSha256'],
    importedArtifactSha256=artifact_pins, setupSha256=digest(config), diagnosticLines=len(log.splitlines()),
    explicitImportClosure=True, reusedPinnedDependencies=True, freshDependencyBuild=False)
(WORK / (MODULE + '.log')).write_text(log, encoding='utf8')
write(previous, record)
if result.returncode != 0 or (not MODULE.startswith('Audit') and record['diagnosticLines']):
    tag = MODULE + '-' + record['sourceSha256'][:12] + '-' + str(record['seconds']).replace('.', 'p')
    for suffix in ('.json', '.log'):
        (DEVELOPMENT / (tag + suffix)).write_bytes((WORK / (MODULE + suffix)).read_bytes())
    (DEVELOPMENT / (tag + '.lean.txt')).write_bytes((LEAN / (MODULE + '.lean')).read_bytes())
state = read(STATE)
state['liveOwnedProcess'] = None
state['currentGroupCurveLegacyLastSourceCheck'] = record
write(STATE, state)
print(json.dumps(record | {'projectDependencySha256': len(PLAN['sourceSha256']),
    'importedArtifactSha256': len(artifact_pins)}), flush=True)
if log:
    print(log, flush=True)
sys.exit(result.returncode)

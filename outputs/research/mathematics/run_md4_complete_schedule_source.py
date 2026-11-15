"""Compile the finite collision-search mathematics against the checked isolated closure."""
from pathlib import Path
from hashlib import sha256
from datetime import UTC, datetime
import json
import runpy
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
module = sys.argv[1]
assert module in ('MD4TrialStepWork55', 'MD4SelectorAccounting55', 'MD4SelectorStepWork55', 'MD4MeasuredAttempt55', 'MD4CompleteSchedule55', 'AuditMD4CompleteSchedule55')
source = ROOT / 'lean' / (module + '.lean')
digest = sha256(source.read_bytes()).hexdigest()
work = ROOT / 'outputs/research/mathematics/paper-p1-p15-source'
development = ROOT / 'outputs/research/mathematics/md4-complete-schedule-development'
development.mkdir(exist_ok=True)


def archive_failure(name):
    target = work / (name + '.json')
    if target.exists():
        previous = json.loads(target.read_text(encoding='utf8'))
        if previous['exitCode'] != 0 or (not name.startswith('Audit') and previous['diagnosticLines']):
            if sha256(source.read_bytes()).hexdigest() == previous['sourceSha256']:
                (development / (name + '-' + previous['sourceSha256'][:12] + '-source.txt')).write_bytes(source.read_bytes())
            for suffix in ('.json', '.log'):
                tag = (name + '-' + previous['sourceSha256'][:12] + '-' + str(previous['exitCode']) +
                       '-' + str(previous['seconds']).replace('.', 'p'))
                (development / (tag + suffix)).write_bytes(
                    (work / (name + suffix)).read_bytes())


archive_failure(module)
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
order, _ = dependency_order([module])
assert 'SubgroupHost57' not in order
dependency_pins = {}
for name in order[:-1]:
    expected = sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest()
    checked = json.loads((work / (name + '.json')).read_text(encoding='utf8'))
    assert checked['exitCode'] == 0 and checked['sourceSha256'] == expected, ('Build dependency first', name)
    dependency_pins[name] = expected
path = ROOT / 'outputs/research/mathematics/controller-wip.json'
state = json.loads(path.read_text(encoding='utf8'))
assert state['liveOwnedProcess'] is None, 'Poll the existing owned compiler first'
state.update(recordedAtUtc=datetime.now(UTC).isoformat(),
             previousGoalTurnClassification='progress', currentGoalTurnClassification='progress',
             liveOwnedProcess={'kind': 'independent mathematical source check', 'module': module,
                               'journal': 'outputs/research/mathematics/paper-p1-p15-source/live.json',
                               'sourceSha256': digest, 'capMiB': 2048})
path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
controller = runpy.run_path(str(ROOT / 'outputs/research/mathematics/run_foundational_paper_sources.py'))
record, log = controller['compile_one'](module, 2048, {module: digest})
assert all(sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest() == expected
           for name, expected in dependency_pins.items()), 'Imported source changed while compiling'
record['projectDependencySha256'] = dependency_pins
controller['write'](work / (module + '.json'), record)
archive_failure(module)
state = json.loads(path.read_text(encoding='utf8'))
state['liveOwnedProcess'] = None
state['currentMD4CompleteScheduleLastSourceCheck'] = record
path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
controller['write'](controller['WORK'] / 'live.json', dict(state='terminal', module=module,
                                                       passed=record['exitCode'] == 0))
if log:
    print(log, flush=True)
sys.exit(record['exitCode'])

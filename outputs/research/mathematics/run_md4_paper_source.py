"""Check one frozen mathematical MD4 module; never execute a native route."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'outputs/research/mathematics'
WORK = BASE / 'paper-p1-p15-source'
PLAN = BASE / 'md4-paper-source-plan.json'
plan = json.loads(PLAN.read_text(encoding='utf8'))
module = sys.argv[1]
assert module in plan['order']
frozen = plan['sourceSha256']
for name, value in frozen.items():
    assert sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest() == value, name
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
order, _ = dependency_order([module])
assert 'SubgroupHost57' not in order
for name in order[:-1]:
    record = json.loads((WORK / (name + '.json')).read_text(encoding='utf8'))
    assert record['exitCode'] == 0 and record['sourceSha256'] == frozen[name], name
state_path = BASE / 'controller-wip.json'
state = json.loads(state_path.read_text(encoding='utf8'))
assert state['liveOwnedProcess'] is None
state.update(previousGoalTurnClassification='progress', currentGoalTurnClassification='progress',
    liveOwnedProcess=dict(kind='MD4 mathematical source check', module=module,
        sourceSha256=frozen[module], journal='outputs/research/mathematics/paper-p1-p15-source/live.json'))
state_path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
controller = runpy.run_path(str(BASE / 'run_foundational_paper_sources.py'))
record, log = controller['compile_one'](module, 2048, frozen)
for name, value in frozen.items():
    assert sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest() == value, name
record['projectDependencySha256'] = {name: frozen[name] for name in order[:-1]}
controller['write'](WORK / (module + '.json'), record)
state = json.loads(state_path.read_text(encoding='utf8'))
state.update(liveOwnedProcess=None, currentMD4PaperLastSourceCheck=record)
state_path.write_text(json.dumps(state, indent=2) + '\n', encoding='utf8')
controller['write'](WORK / 'live.json', dict(state='terminal', module=module, passed=record['exitCode'] == 0))
if log:
    print(log, flush=True)
sys.exit(record['exitCode'])

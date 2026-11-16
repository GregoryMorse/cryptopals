"""Resume the registered source-only RSA probability closure, one compiler at a time."""
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'outputs/research/mathematics'
WORK = BASE / 'rsa39-entry-source'
REGISTRATION = BASE / 'rsa39-entry-registration.json'
PROGRESS = BASE / 'rsa39-entry-build-progress.json'
STATE = BASE / 'controller-wip.json'
RESOURCE = BASE / 'rsa39-entry-resource-profile.json'


def read(path): return json.loads(path.read_text(encoding='utf8'))
def digest(path): return sha256(path.read_bytes()).hexdigest()
def write(path, value): path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


plan = read(REGISTRATION)
resource = read(RESOURCE)
assert resource['internalCapMiB'] == 2048 and resource['oneOwnedCompiler']
assert resource['osCapsToTry'] == [6144]
for path, expected in resource['lowerCapFailureEvidenceSha256'].items(): assert digest(ROOT / path) == expected
state = read(STATE)
assert state['liveOwnedProcess'] is None
assert not state.get('liveOwnedSourceBuild'), 'Observe the previous supervisor before resuming'
for path, expected in plan['sourceSha256'].items(): assert digest(ROOT / path) == expected
for path, expected in plan['reservedSourceSha256'].items(): assert digest(ROOT / path) == expected
progress = dict(recordedAtUtc=datetime.now(UTC).isoformat(), registrationSha256=digest(REGISTRATION), resourceProfileSha256=digest(RESOURCE),
                status='running', supervisorPid=os.getpid(), completed=[], attempts=[], currentModule=None,
                total=len(plan['missingExactSourceOrder']), completeGoal=False)
if PROGRESS.is_file():
    old = read(PROGRESS)
    assert old['status'] in ['failed', 'complete', 'reconfigure-requested'], 'Verify terminal supervisor state before restarting'
    assert old['registrationSha256'] == progress['registrationSha256']
    progress['attempts'] = old['attempts']
state['liveOwnedSourceBuild'] = dict(kind='R39-C serial source-only verification', supervisorPid=os.getpid(),
                                   progress=PROGRESS.relative_to(ROOT).as_posix())
write(STATE, state)
WORK.mkdir(exist_ok=True)
write(PROGRESS, progress)
exit_code = 0
try:
    for module in plan['missingExactSourceOrder']:
        for path, expected in plan['sourceSha256'].items(): assert digest(ROOT / path) == expected, path
        for path, expected in plan['reservedSourceSha256'].items(): assert digest(ROOT / path) == expected, path
        record_path = WORK / (module + '.json')
        if record_path.is_file():
            old = read(record_path)
            if old['exitCode'] == 0 and old['sourceSha256'] == plan['sourceSha256']['lean/' + module + '.lean']:
                for path, expected in old['projectDependencySha256'].items(): assert digest(ROOT / path) == expected
                assert (WORK / 'artifacts' / (module + '.olean')).is_file()
                progress['completed'].append(module)
                write(PROGRESS, progress)
                continue
        progress['currentModule'] = module
        write(PROGRESS, progress)
        succeeded = False
        for cap in resource['osCapsToTry']:
            # The resource profile retains measured insufficient family import budgets.
            result = subprocess.run([sys.executable, '-X', 'utf8', str(BASE / 'run_rsa39_entry_with_os_cap.py'),
                                     module, str(cap)], cwd=ROOT, capture_output=True, text=True, encoding='utf8')
            if result.returncode == 75:
                progress['status'] = 'reconfigure-requested'
                print(result.stdout, flush=True)
                break
            record = read(record_path)
            memory = read(WORK / (module + '-windows-memory-' + str(cap) + '.json'))
            progress['attempts'].append(dict(module=module, osCapMiB=cap, exitCode=result.returncode,
                                            compilerSeconds=record['compilerSeconds'], peakJobMemoryMiB=memory['peakJobMemoryMiB']))
            write(PROGRESS, progress)
            if result.returncode == 0 and record['diagnosticLines'] == 0:
                progress['completed'].append(module)
                write(PROGRESS, progress)
                print(json.dumps(dict(module=module, done=len(progress['completed']), total=progress['total'],
                                      capMiB=cap, seconds=record['compilerSeconds'], peakMiB=memory['peakJobMemoryMiB'])), flush=True)
                succeeded = True
                break
            log = (WORK / (module + '.log')).read_text(encoding='utf8')
            allocation_failure = ('bad_alloc' in log or 'out of memory' in log.lower() or
                                  ('failed to read file' in log and memory['peakJobMemoryMiB'] >= cap - 8))
            print(json.dumps(dict(module=module, terminalFailure=True, allocationFailure=allocation_failure,
                                  capMiB=cap, peakMiB=memory['peakJobMemoryMiB'], output=log[-3500:])), flush=True)
            if not allocation_failure:
                break
        if not succeeded:
            if progress['status'] != 'reconfigure-requested': progress['status'] = 'failed'
            exit_code = 1
            break
    else:
        progress['status'] = 'complete'
        progress['currentModule'] = None
finally:
    if progress['status'] == 'running': progress['status'] = 'failed'
    progress['finishedAtUtc'] = datetime.now(UTC).isoformat()
    write(PROGRESS, progress)
    state = read(STATE)
    assert state['liveOwnedProcess'] is None, 'Observe the owned compiler before clearing supervisor state'
    state['liveOwnedSourceBuild'] = None
    state['currentRsa39EntryBuildProgress'] = PROGRESS.relative_to(ROOT).as_posix()
    write(STATE, state)
print(json.dumps(dict(status=progress['status'], completed=len(progress['completed']), total=progress['total'])), flush=True)
sys.exit(exit_code)

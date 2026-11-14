"""Resume the fixed source-only suffix sweep, one OS-limited compiler at a time."""
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
CHECKS = WORK / 'paper-p1-p15-source'
JOURNAL = WORK / 'compression-admissions-local-live.json'
PAUSE = WORK / 'compression-admissions-pause.json'
COMPLETE = WORK / 'compression-admissions-local-complete.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def save(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


modules = ['CompressionSuffixAdmission' + str(depth).zfill(2) for depth in range(1, 45)]
order, _ = dependency_order(modules)
assert 'SubgroupHost57' not in order
frozen = {name: digest(ROOT / 'lean' / (name + '.lean')) for name in order}
receipt = read(ROOT / 'docs/benchmarks/compression-suffix-source-checkpoint.json')
for path, expected in receipt['sourceSha256'].items() | receipt['preparedUncheckedSourceSha256'].items():
    assert digest(ROOT / path) == expected, path
reserved = receipt['reservedSourceSha256']
state = read(WORK / 'controller-wip.json')
assert state['liveOwnedProcess'] is None, 'Poll the confirmed existing source process first'
if JOURNAL.exists():
    previous = read(JOURNAL)
    assert previous['state'] in ('complete', 'paused', 'failed'), 'Recover the recorded controller handle first'
assert not PAUSE.exists(), 'Clear an acknowledged pause request before starting a new controller'
records = {}
started = datetime.now(UTC).isoformat()


def journal(state, **extra):
    save(JOURNAL, dict(state=state, controllerPid=os.getpid(), startedAtUtc=started,
        recordedAtUtc=datetime.now(UTC).isoformat(), checkedStages=len(records),
        completedModules=list(records), remainingModules=[name for name in modules if name not in records],
        sourceSha256=frozen, reservedSourceSha256=reserved, windowsJobMemoryCapMiB=2048, **extra))


try:
    for name in modules:
        assert all(digest(ROOT / 'lean' / (module + '.lean')) == value for module, value in frozen.items()), 'Queued source changed'
        assert all(digest(ROOT / path) == expected for path, expected in reserved.items()), 'Reserved source changed'
        source_path = CHECKS / (name + '.json')
        memory_path = CHECKS / (name + '-windows-memory.json')
        reused = False
        if source_path.exists() and memory_path.exists():
            source, memory = read(source_path), read(memory_path)
            reused = (source['exitCode'] == source['diagnosticLines'] == 0 and source['sourceSha256'] == frozen[name]
                and memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == 2048)
        if not reused:
            if PAUSE.exists():
                journal('paused', nextModule=name, pauseRequest=read(PAUSE))
                print(json.dumps(dict(paused=True, checkedStages=len(records), nextModule=name)), flush=True)
                sys.exit(0)
            journal('compiling', currentModule=name)
            subprocess.run([sys.executable, '-X', 'utf8', str(WORK / 'run_compression_limited.py'), name], cwd=ROOT, check=True)
        source, memory = read(source_path), read(memory_path)
        assert source['exitCode'] == source['diagnosticLines'] == 0 and source['sourceSha256'] == frozen[name]
        assert source['sourceStableDuringCompilation'] and memory['exitCode'] == 0
        assert memory['windowsJobMemoryCapMiB'] == 2048 and memory['peakJobMemoryMiB'] < 2051
        assert source['projectDependencySha256'] == {module: frozen[module] for module in dependency_order([name])[0][:-1]}
        records[name] = dict(source=source, memory=memory, reused=reused)
        journal('between stages', lastModule=name)
        print(json.dumps(dict(checkedStages=len(records), lastModule=name, reused=reused)), flush=True)
    assert all(digest(ROOT / 'lean' / (module + '.lean')) == value for module, value in frozen.items())
    save(COMPLETE, dict(passed=True, sourceSha256=frozen, records=records, modules=modules,
        suffixStages=44, alignmentConditions=2860, kernelStructuralChecks=True,
        cachedOutputLengthsAssumed=False, windowsJobMemoryCapMiB=2048))
    journal('complete', receipt=COMPLETE.relative_to(ROOT).as_posix())
except SystemExit:
    raise
except BaseException as failure:
    journal('failed', error=repr(failure))
    raise

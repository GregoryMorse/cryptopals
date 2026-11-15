"""One owned serial MD4 mathematical closure, with per-compiler Windows caps."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'outputs/research/mathematics'
WORK = BASE / 'paper-p1-p15-source'
DEV = BASE / 'md4-paper-development'
DEV.mkdir(exist_ok=True)
plan = json.loads((BASE / 'md4-paper-source-plan.json').read_text(encoding='utf8'))
records = {}
for index, module in enumerate(plan['order']):
    for name, expected in plan['sourceSha256'].items():
        assert sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest() == expected, name
    path = WORK / (module + '.json')
    artifact = WORK / 'artifacts' / (module + '.olean')
    if path.exists() and artifact.exists():
        record = json.loads(path.read_text(encoding='utf8'))
        if (record['exitCode'] == record['diagnosticLines'] == 0 and record['sourceStableDuringCompilation']
                and record['sourceSha256'] == plan['sourceSha256'][module]):
            records[module] = record
            print('REUSE ' + module, flush=True)
            continue
    for cap in [2048, 3072, 4096]:
        print(str(index + 1) + '/' + str(len(plan['order'])) + ' BUILD ' + module + ' OS=' + str(cap), flush=True)
        result = subprocess.run([sys.executable, '-X', 'utf8', str(BASE / 'run_md4_paper_with_os_cap.py'), module, str(cap)],
            cwd=ROOT, capture_output=True, text=True, encoding='utf8')
        print(result.stdout, end='', flush=True)
        if result.stderr:
            print(result.stderr, flush=True)
        record = json.loads(path.read_text(encoding='utf8'))
        memory_path = WORK / (module + '-windows-memory-' + str(cap) + '.json')
        memory = json.loads(memory_path.read_text(encoding='utf8'))
        if result.returncode == record['exitCode'] == 0:
            assert record['diagnosticLines'] == 0, ('Unexpected diagnostics', module)
            records[module] = record
            break
        tag = module + '-' + plan['sourceSha256'][module][:12] + '-' + str(cap)
        for source, suffix in [(path, '.json'), (path.with_suffix('.log'), '.log'), (memory_path, '-windows-memory.json')]:
            (DEV / (tag + suffix)).write_bytes(source.read_bytes())
        log = path.with_suffix('.log').read_text(encoding='utf8')
        assert ('memory_exception' in log or memory['peakJobMemoryMiB'] >= cap - 12) and cap < 4096, module
    summary = dict(passed=False, checked=len(records), total=len(plan['order']), nextIndex=index + 1,
        lastModule=module, sourceSha256=plan['sourceSha256'], completeGoal=False)
    (BASE / 'md4-paper-source-progress.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf8')
summary.update(passed=True, sourceCompilation=records)
(BASE / 'md4-paper-source-complete.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf8')
print('PASS MD4 mathematical source closure: ' + str(len(records)) + ' modules', flush=True)

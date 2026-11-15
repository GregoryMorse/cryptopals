"""Check the frozen corrected-paper differential family, one compiler at a time."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = ROOT / 'outputs/research/mathematics'
WORK = BASE / 'paper-p1-p15-source'
DEV = BASE / 'md4-paper124-development'
DEV.mkdir(exist_ok=True)
plan = json.loads((BASE / 'md4-paper124-source-plan.json').read_text(encoding='utf8'))
frozen = plan['originalSourceSha256'] | plan['newSources']
records = {}
for index, module in enumerate(plan['modules']):
    for path, expected in frozen.items():
        assert sha256((ROOT / path).read_bytes()).hexdigest() == expected, path
    path = WORK / (module + '.json')
    if path.exists() and (WORK / 'artifacts' / (module + '.olean')).exists():
        record = json.loads(path.read_text(encoding='utf8'))
        if (record['exitCode'] == record['diagnosticLines'] == 0 and record['sourceStableDuringCompilation']
                and record['sourceSha256'] == frozen['lean/' + module + '.lean']):
            records[module] = record
            print('REUSE ' + module, flush=True)
            continue
    cap = 2048 if module == 'MD4Paper124Path55' else 3072
    print(str(index + 1) + '/' + str(len(plan['modules'])) + ' BUILD ' + module, flush=True)
    result = subprocess.run([sys.executable, '-X', 'utf8', str(BASE / 'run_md4_paper124_with_os_cap.py'), module, str(cap)],
        cwd=ROOT, capture_output=True, text=True, encoding='utf8')
    print(result.stdout, end='', flush=True)
    if result.stderr:
        print(result.stderr, flush=True)
    if result.returncode:
        raise SystemExit(result.returncode)
    record = json.loads(path.read_text(encoding='utf8'))
    if record['diagnosticLines']:
        raise SystemExit('Unexpected source diagnostics: ' + module)
    records[module] = record
    summary = dict(passed=False, checked=len(records), total=len(plan['modules']),
        lastModule=module, nextIndex=index + 1, frozenSourceSha256=frozen, completeGoal=False)
    (BASE / 'md4-paper124-progress.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf8')
summary = dict(passed=True, checked=len(records), modules=plan['modules'],
    sourceCompilation=records, frozenSourceSha256=frozen, completeR104b4=False, completeGoal=False)
(BASE / 'md4-paper124-complete.json').write_text(json.dumps(summary, indent=2) + '\n', encoding='utf8')
print('PASS corrected-paper differential family: ' + str(len(records)) + ' modules', flush=True)

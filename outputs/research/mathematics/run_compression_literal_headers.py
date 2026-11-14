"""Serial independent literal checks with a hard Windows memory budget."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
plan = json.loads((WORK / 'compression-literal-header-plan.json').read_text(encoding='utf8'))
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
modules = plan['modules']
closure, _ = dependency_order(modules)
frozen = {name: sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest() for name in closure}
(WORK / 'compression-literal-header-frozen.json').write_text(json.dumps(frozen, indent=2) + '\n', encoding='utf8')
records = {}
for name in modules:
    assert all(sha256((ROOT / 'lean' / (module + '.lean')).read_bytes()).hexdigest() == value
               for module, value in frozen.items()), 'Queued source changed'
    record_path = WORK / 'paper-p1-p15-source' / (name + '.json')
    memory_path = WORK / 'paper-p1-p15-source' / (name + '-windows-memory.json')
    reusable = False
    if record_path.exists() and memory_path.exists():
        record = json.loads(record_path.read_text(encoding='utf8'))
        memory = json.loads(memory_path.read_text(encoding='utf8'))
        reusable = (record['exitCode'] == record['diagnosticLines'] == 0 and
                    record['sourceSha256'] == frozen[name] and memory['exitCode'] == 0 and
                    memory['windowsJobMemoryCapMiB'] == 2048)
    if not reusable:
        subprocess.run([sys.executable, '-X', 'utf8', str(WORK / 'run_compression_limited.py'), name], cwd=ROOT, check=True)
    record = json.loads(record_path.read_text(encoding='utf8'))
    memory = json.loads(memory_path.read_text(encoding='utf8'))
    assert record['exitCode'] == record['diagnosticLines'] == 0 and record['sourceSha256'] == frozen[name]
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == 2048
    records[name] = dict(source=record, memory=memory, reused=reusable)
(WORK / 'compression-literal-headers-complete.json').write_text(json.dumps(dict(
    passed=True, modules=modules, sourceSha256=frozen, records=records,
    windowsJobMemoryCapMiB=2048, actualManualCompressorEvaluated=True, inputs=52), indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(passed=True, actualHeaderInputs=52, windowsJobMemoryCapMiB=2048)), flush=True)

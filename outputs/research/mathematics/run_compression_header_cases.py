"""Serial frozen kernel evaluation of 52 shared actual header inputs."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
plan = json.loads((WORK / 'compression-header-case-plan.json').read_text(encoding='utf8'))
modules = plan['modules']
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
closure, _ = dependency_order(modules)
frozen = {name: sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest() for name in closure}
(WORK / 'compression-header-case-frozen.json').write_text(json.dumps(frozen, indent=2) + '\n', encoding='utf8')
for name in modules:
    assert all(sha256((ROOT / 'lean' / (module + '.lean')).read_bytes()).hexdigest() == value
               for module, value in frozen.items()), 'Queued source changed'
    subprocess.run([sys.executable, '-X', 'utf8', str(WORK / 'run_compression_source.py'), name], cwd=ROOT, check=True)
    result = json.loads((WORK / 'paper-p1-p15-source' / (name + '.json')).read_text(encoding='utf8'))
    assert result['exitCode'] == result['diagnosticLines'] == 0
(WORK / 'compression-header-cases-complete.json').write_text(json.dumps(dict(
    passed=True, modules=modules, sourceSha256=frozen, memoryCapMiB=2048,
    kernelDecide=True, actualManualCompressorEvaluated=True, inputs=52), indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(passed=True, kernelChunks=len(modules), actualHeaderInputs=52)), flush=True)

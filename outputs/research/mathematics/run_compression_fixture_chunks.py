"""Serial frozen source/kernel checks for the remaining finite-profile chunks."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
plan = json.loads((WORK / 'compression-fixture-proof-plan.json').read_text(encoding='utf8'))
modules = plan['modules']
assert modules[0] == 'CompressionFixtureChunk00'
frozen = {name: sha256((ROOT / 'lean' / (name + '.lean')).read_bytes()).hexdigest()
          for name in ['CompressionFixtureChecks', *modules]}
(WORK / 'compression-fixture-frozen.json').write_text(json.dumps(frozen, indent=2) + '\n', encoding='utf8')
for name in modules:
    assert all(sha256((ROOT / 'lean' / (module + '.lean')).read_bytes()).hexdigest() == value
               for module, value in frozen.items()), 'Queued source changed'
    record_path = WORK / 'paper-p1-p15-source' / (name + '.json')
    if name == modules[0]:
        record = json.loads(record_path.read_text(encoding='utf8'))
        assert record['exitCode'] == record['diagnosticLines'] == 0 and record['sourceSha256'] == frozen[name]
        continue
    subprocess.run([sys.executable, '-X', 'utf8', str(WORK / 'run_compression_source.py'), name], cwd=ROOT, check=True)
    record = json.loads(record_path.read_text(encoding='utf8'))
    assert record['exitCode'] == record['diagnosticLines'] == 0 and record['sourceSha256'] == frozen[name]
(WORK / 'compression-fixture-chunks-complete.json').write_text(json.dumps(dict(
    passed=True, modules=modules, sourceSha256=frozen, memoryCapMiB=2048,
    kernelDecide=True, exactProfileOriginProved=False), indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(passed=True, kernelChunks=len(modules), exactProfileOriginProved=False)), flush=True)

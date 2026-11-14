"""Check the fifteen exact-name partitions serially, with bounded OS memory."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
CHECKS = WORK / 'paper-p1-p15-source'
modules = ['AuditPaperScopeP1P15P'+str(i).zfill(2) for i in range(1,16)]
pins = {name:sha256((ROOT/'lean'/(name+'.lean')).read_bytes()).hexdigest() for name in modules}
completed = []
for module in modules:
    for name,digest in pins.items():
        assert sha256((ROOT/'lean'/(name+'.lean')).read_bytes()).hexdigest() == digest
    record_path = CHECKS/(module+'.json')
    if record_path.exists():
        previous = json.loads(record_path.read_text(encoding='utf8'))
        if previous['exitCode'] == 0 and previous['sourceSha256'] == pins[module]:
            completed.append(module)
            print(json.dumps(dict(checked=len(completed),module=module,reusedExactHash=True)),flush=True)
            continue
    accepted = False
    for cap in [2048,3072,4096]:
        failed_path = CHECKS/(module+'-windows-memory-'+str(cap)+'.json')
        if record_path.exists() and failed_path.exists():
            old_record = json.loads(record_path.read_text(encoding='utf8'))
            old_memory = json.loads(failed_path.read_text(encoding='utf8'))
            if old_record['sourceSha256'] == pins[module] and old_memory['exitCode'] != 0 and old_memory['peakJobMemoryMiB'] >= cap-8:
                print(json.dumps(dict(module=module,reusedMemoryFailureAtMiB=cap)),flush=True)
                continue
        command = [sys.executable,'-X','utf8',str(WORK/'run_paper_scope_with_os_cap.py'),module,str(cap)]
        result = subprocess.run(command,cwd=ROOT,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,encoding='utf8')
        record = json.loads((CHECKS/(module+'.json')).read_text(encoding='utf8'))
        memory = json.loads((CHECKS/(module+'-windows-memory-'+str(cap)+'.json')).read_text(encoding='utf8'))
        if result.returncode == record['exitCode'] == memory['exitCode'] == 0:
            assert record['sourceSha256'] == pins[module]
            accepted = True
            completed.append(module)
            print(json.dumps(dict(checked=len(completed),module=module,seconds=record['seconds'],
                capMiB=cap,peakMiB=memory['peakJobMemoryMiB'])),flush=True)
            break
        print(result.stdout,flush=True)
        assert cap < 4096 and memory['peakJobMemoryMiB'] >= cap-8, 'Actual proof error or retry budget exhausted'
    assert accepted,module
    (WORK/'paper-scope-queries-live.json').write_text(json.dumps(dict(
        recordedAtUtc=datetime.now(UTC).isoformat(),completed=completed,
        remaining=modules[len(completed):],sourceSha256=pins),indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(passed=True,partitions=len(completed))),flush=True)

"""Fresh source-only dependency build; compile independent stages concurrently."""
import argparse
from concurrent.futures import ThreadPoolExecutor, wait, FIRST_COMPLETED
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parent


def compile_one(lean, module, cap):
    if sys.platform.startswith('linux'):
        import resource
        resource.setrlimit(resource.RLIMIT_DATA, (cap * 1024 * 1024, cap * 1024 * 1024))
    env = os.environ.copy()
    env['LEAN_PATH'] = str(ROOT / 'artifacts')
    env['LEAN_NUM_THREADS'] = '1'
    command = [lean, '-M', str(cap), '-D', 'exponentiation.threshold=2048',
               module + '.lean', '-o', str(ROOT / 'artifacts' / (module + '.olean'))]
    os.chdir(ROOT / 'src')
    os.execve(lean, command, env)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--workers', type=int, default=32)
    parser.add_argument('--lean')
    parser.add_argument('--compile-one')
    parser.add_argument('--cap', type=int, default=2048)
    args = parser.parse_args()
    lean = args.lean or shutil.which('lean')
    assert lean, 'Install/use the pinned Lean 4.35.0-rc3 toolchain first'
    # Keep an elan shim's basename: resolving a symlink to `elan` changes
    # its argv[0] dispatch and can select the manager instead of Lean.
    lean = str(Path(lean).absolute())
    if args.compile_one:
        compile_one(lean, args.compile_one, args.cap)
        return
    assert 1 <= args.workers <= 32 and args.cap == 2048
    version = subprocess.check_output([lean, '--version'], cwd=ROOT, text=True)
    assert '4.35.0-rc3' in version, version
    plan = json.loads((ROOT / 'plan.json').read_text(encoding='utf8'))
    for path, expected in plan['sourceSha256'].items():
        assert sha256((ROOT / path).read_bytes()).hexdigest() == expected, path
    (ROOT / 'artifacts').mkdir(exist_ok=True)
    (ROOT / 'logs').mkdir(exist_ok=True)
    pending, completed, active = set(plan['order']), {}, {}

    def build(module):
        start = time.monotonic()
        result = subprocess.run([sys.executable, str(Path(__file__).resolve()), '--compile-one', module,
                                 '--lean', lean, '--cap', str(args.cap)], cwd=ROOT,
                                capture_output=True, text=True, encoding='utf8')
        log = result.stdout + result.stderr
        (ROOT / 'logs' / (module + '.log')).write_text(log, encoding='utf8')
        path = ROOT / 'src' / (module + '.lean')
        record = dict(module=module, exitCode=result.returncode, diagnosticLines=len(log.splitlines()),
                      seconds=round(time.monotonic() - start, 3), sourceSha256=sha256(path.read_bytes()).hexdigest(),
                      memoryCapMiB=args.cap, linuxRlimitData=sys.platform.startswith('linux'))
        (ROOT / 'logs' / (module + '.json')).write_text(json.dumps(record, indent=2) + '\n', encoding='utf8')
        print(json.dumps(record), flush=True)
        return record

    start = time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        while pending or active:
            failed = any(record['exitCode'] or record['diagnosticLines'] for record in completed.values())
            if not failed:
                ready = [module for module in plan['order'] if module in pending and
                         all(dependency in completed for dependency in plan['dependencies'][module])]
                for module in ready[:args.workers - len(active)]:
                    pending.remove(module)
                    active[pool.submit(build, module)] = module
            if not active:
                break
            done, _ = wait(active, return_when=FIRST_COMPLETED)
            for future in done:
                module = active.pop(future)
                completed[module] = future.result()
    for path, expected in plan['sourceSha256'].items():
        assert sha256((ROOT / path).read_bytes()).hexdigest() == expected, path
    passed = not pending and len(completed) == len(plan['order']) and all(
        record['exitCode'] == record['diagnosticLines'] == 0 for record in completed.values())
    report = dict(passed=passed, sourceStable=True, version=version.strip(), maximumCompilers=args.workers,
                  seconds=round(time.monotonic() - start, 3), pending=sorted(pending), records=completed)
    (ROOT / 'complete.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf8')
    print(json.dumps(dict(passed=passed, checked=len(completed), seconds=report['seconds'])), flush=True)
    sys.exit(0 if passed else 1)


if __name__ == '__main__':
    main()

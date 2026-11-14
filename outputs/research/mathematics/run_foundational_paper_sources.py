"""Isolated serial source checks for P1-P15; never load delegated drafts."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
LEAN = ROOT / 'lean'
WORK = ROOT / 'outputs/research/mathematics/paper-p1-p15-source'
WORK.mkdir(exist_ok=True)
ARTIFACTS = WORK / 'artifacts'
ARTIFACTS.mkdir(exist_ok=True)
PLAN = ROOT / 'outputs/research/mathematics/paper-p1-p15-root-plan.json'
TOOL = 'C:/Users/Gregory/.elan/toolchains/leanprover--lean4---v4.35.0-rc3/bin/lean.exe'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def write(path, value):
    path.write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


def read(path):
    return json.loads(path.read_text(encoding='utf8'))


def compile_one(module, cap, frozen):
    source = LEAN / (module + '.lean')
    assert digest(source) == frozen[module]
    imports = re.findall(r'^(?:public )?import (\S+)', source.read_text(encoding='utf8'), re.M)
    setup = read(LEAN / '.lake/build/ir/SchoofTraceCRT.setup.json')
    arts = {}
    for name in ['SchoofTraceCRT', 'AuditSubgroupSource57', 'AuditSubgroupPlan57',
                 'AuditSubgroupArithmetic57', *imports, module]:
        config = WORK / (name + '.setup.json')
        if not config.is_file():
            config = LEAN / '.lake/build/ir' / (name.replace('.', '/') + '.setup.json')
        if config.is_file():
            arts.update(read(config)['importArts'])
    project = {p.stem for p in LEAN.glob('*.lean')}
    for name in project:
        arts.pop(name, None)
    for path in ARTIFACTS.glob('*.olean'):
        assert path.stem != 'SubgroupHost57'
        arts[path.stem] = [[str(path)]]
    is_module = source.read_text(encoding='utf8').splitlines()[0] == 'module'
    for groups in arts.values():
        for group in groups:
            if group and str(group[0]).endswith('.olean'):
                for ext in ('.server', '.private'):
                    if ext == '.private' and is_module:
                        continue
                    extra = str(group[0]) + ext
                    if Path(extra).is_file() and extra not in group:
                        group.append(extra)
    setup.update(name=module, importArts=arts, isModule=is_module)
    config = WORK / (module + '.setup.json')
    write(config, setup)
    env = os.environ.copy()
    env['LEAN_NUM_THREADS'] = '2'
    env['LEAN_PATH'] = os.pathsep.join(str(p) for p in [ARTIFACTS,
        *sorted((LEAN / '.lake/packages').glob('*/.lake/build/lib/lean'))])
    command = [TOOL, '-M', str(cap), '-D', 'exponentiation.threshold=2048',
               str(source), '--setup', str(config), '-o', str(ARTIFACTS / (module + '.olean'))]
    print(json.dumps(dict(starting=module, cap=cap)), flush=True)
    write(WORK / 'live.json', dict(module=module, cap=cap, pid=os.getpid(),
                                  state='source compiler running', sourceSha256=frozen[module]))
    start = time.monotonic()
    result = subprocess.run(command, cwd=LEAN, env=env, capture_output=True, text=True, encoding='utf8')
    log = result.stdout + result.stderr
    stable = digest(source) == frozen[module]
    record = dict(module=module, exitCode=result.returncode if stable else 1,
                  memoryCapMiB=cap, seconds=round(time.monotonic()-start, 3),
                  sourceSha256=frozen[module], sourceStableDuringCompilation=stable,
                  diagnosticLines=len(log.splitlines()),
                  extraCompilerArguments=['-D', 'exponentiation.threshold=2048'],
                  isolatedArtifacts=True)
    (WORK / (module + '.log')).write_text(log, encoding='utf8')
    write(WORK / (module + '.json'), record)
    print(json.dumps(record), flush=True)
    return record, log


def main():
    plan = read(PLAN)
    targets = plan['roots'] if len(sys.argv) == 1 else [sys.argv[1]]
    order, deps = dependency_order(targets)
    assert 'SubgroupHost57' not in order
    frozen = {name: digest(LEAN / (name + '.lean')) for name in order}
    write(WORK / 'frozen.json', dict(roots=targets, order=order, dependencies=deps,
                                   sourceSha256=frozen, toolchain=TOOL,
                                   extraCompilerArguments=['-D', 'exponentiation.threshold=2048']))
    records = {}
    for module in order:
        assert all(digest(LEAN / (name + '.lean')) == value for name, value in frozen.items()), 'Queued source changed'
        for cap in (2048, 3072, 4096):
            record, log = compile_one(module, cap, frozen)
            if record['exitCode'] == 0:
                assert record['diagnosticLines'] == 0, ('Unexpected source diagnostics', module)
                break
            for ext in ('.json', '.log'):
                (WORK / (module + '-' + frozen[module][:12] + '-' + str(cap) + '-attempt' + ext)).write_bytes(
                    (WORK / (module + ext)).read_bytes())
            if 'lean::memory_exception' not in log or cap == 4096:
                raise RuntimeError(('Source check failed', module, log[-3000:]))
        records[module] = record
    write(WORK / 'live.json', dict(state='terminal', passed=True, checked=len(records)))
    write(WORK / 'complete.json', dict(passed=True, roots=targets, modules=order,
                                     sourceSha256=frozen, sourceCompilation=records,
                                     protectedExcluded=True, freshSourceBuild=True))
    print(json.dumps(dict(passed=True, modules=len(records), isolated=True)), flush=True)


if __name__ == '__main__':
    main()

"""R10.4a1 general manual-codec theorem/source checkpoint; no native execution."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/paper-p1-p15-source/'
PRIOR = 'docs/benchmarks/foundational-paper-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/lzss-program-source-checkpoint.json'
SEED = 'outputs/research/mathematics/lzss-program-seed.json'
MODULES = ['LZSSCache', 'LZSSMatch', 'LZSSSelection', 'LZSSProgram',
           'LZSSDecoder', 'LZSSWire', 'LZSSInterfaces']
AUDIT = 'AuditLZSSProgram'
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


def main():
    mode = sys.argv[1]
    assert mode in ('prepare', 'finish', 'verify')
    prior = read(PRIOR)
    assert prior['passed'] and not prior['completeGoal']
    for key in ['sourceSha256', 'sourceCheckEvidenceSha256', 'retainedEvidenceSha256',
                'reservedSourceSha256', 'toolchainConfigurationSha256']:
        verify(prior[key])
    names, sources, checks, records = [], {}, {}, {}
    for module in MODULES:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M)
        assert re.findall(r'^namespace (\S+)', source, re.M) == ['Cryptopals.LZSS']
        names += ['Cryptopals.LZSS.' + name for name in re.findall(r'^theorem (\w+)', source, re.M)]
        sources[path] = digest(path)
        record = records[module] = read(WORK + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path]
        assert record['memoryCapMiB'] == 2048
        verify({'lean/' + name + '.lean': value for name, value in record['projectDependencySha256'].items()})
        for suffix in ('.json', '.log'):
            checks[WORK + module + suffix] = digest(WORK + module + suffix)
    assert len(names) == len(set(names)) == 70
    audit = ''.join('import ' + module + '\n' for module in MODULES)
    audit += '\n' + ''.join('#print axioms ' + name + '\n' for name in names)
    audit_path = 'lean/' + AUDIT + '.lean'
    if mode == 'prepare':
        (ROOT / audit_path).write_text(audit, encoding='utf8')
    else:
        assert (ROOT / audit_path).read_text(encoding='utf8') == audit
    sources[audit_path] = digest(audit_path)
    closure, graph = dependency_order(MODULES)
    assert 'SubgroupHost57' not in closure
    dependencies = {}
    for module in closure:
        if module not in MODULES:
            path = 'lean/' + module + '.lean'
            assert path in prior['sourceSha256'] and digest(path) == prior['sourceSha256'][path], path
            dependencies[path] = digest(path)
    native = {path: digest(path) for path in ['Python/Set7/lzss_manual.py', 'CSharp/Set7/LzssManual.cs']}
    script_paths = ['outputs/research/mathematics/run_lzss_source.py',
                    'outputs/research/mathematics/checkpoint_lzss_program.py']
    development = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
                   for path in sorted((ROOT / 'outputs/research/mathematics/lzss-development').glob('*'))}
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=dependencies,
                sourceCheckEvidenceSha256=checks, nativeSourceSha256=native,
                developmentEvidenceSha256=development,
                checkpointScriptSha256={path: digest(path) for path in script_paths},
                priorReceiptSha256={PRIOR: digest(PRIOR)},
                reservedSourceSha256=prior['reservedSourceSha256'],
                toolchainConfigurationSha256=prior['toolchainConfigurationSha256'])
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(MODULES), prerequisites=len(dependencies))))
        return
    assert read(SEED) == seed
    query = read(WORK + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == sources[audit_path] and query['memoryCapMiB'] == 2048
    verify({'lean/' + name + '.lean': value for name, value in query['projectDependencySha256'].items()})
    log = (ROOT / (WORK + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axiom_map = {}
    for name, raw in found:
        axioms = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
        assert axioms <= ALLOWED_AXIOMS, (name, axioms)
        axiom_map[name] = sorted(axioms)
    query_pins = {WORK + AUDIT + ext: digest(WORK + AUDIT + ext) for ext in ('.json', '.log')}
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
                   pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
                   modules=MODULES, theorems=len(names), theoremNames=names, **seed,
                   axiomDependencies=axiom_map, exactNameAxiomQuery=query,
                   sourceCompilation=records, sourceCompilerSeconds=round(sum(item['seconds'] for item in records.values()), 3),
                   queryEvidenceSha256=query_pins, projectImportGraph=graph,
                   freshCombinedExactNameQuery=True, freshComponentSourceBuild=True,
                   freshCombinedSourceBuild=False, prerequisiteSourceChecksReusedByExactHash=True,
                   nativeCodeChanged=False, nativeCodeExecuted=False,
                   nativeCorrespondence='Algorithmic handwritten-codec correspondence; exact key encodings and pair decoder proved. Native runtime/AST/physical resource semantics are not asserted.',
                   mathematicalDomain='All finite byte lists; exact natural indices and counts; every byte value. Empty inputs and overlapping references included.',
                   nativeRepresentationDomain='Native indices, additions and allocation within their supported non-overflowing domains; not a physical memory bound.',
                   recoveryFailure='Empty event for codec roundtrip on the full mathematical input domain; this is not the challenge-51 secret-selection guarantee.',
                   completeR104a1=True, completeR104a=False, completeA6e2=False,
                   completeMathematics=False, completeGoal=False,
                   next='R10.4a2: exact first-eight beam selection and checked recovery certificate domain',
                   sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    if mode == 'finish':
        write(RECEIPT, receipt)
    else:
        previous = read(RECEIPT)
        for key in ('recordedAtUtc', 'sourceCheckpointCommit'):
            receipt[key] = previous[key]
        assert receipt == previous
    print(json.dumps(dict(passed=True, verified=mode == 'verify', completeR104a1=True,
                         endpoints=len(names), modules=len(MODULES), prerequisites=len(dependencies),
                         sourceCompilerSeconds=receipt['sourceCompilerSeconds'], querySeconds=query['seconds'])))


if __name__ == '__main__':
    main()

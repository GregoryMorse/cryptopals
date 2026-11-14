"""Source-derived compression proof checkpoint; concrete row sweep remains open."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/'
CHECKS = WORK + 'paper-p1-p15-source/'
RECEIPT = 'docs/benchmarks/compression-suffix-source-checkpoint.json'
SEED = WORK + 'compression-suffix-seed.json'
PRIOR = 'docs/benchmarks/compression-beam-component-source-checkpoint.json'
CODEC = 'docs/benchmarks/lzss-program-source-checkpoint.json'
AUDIT = 'AuditCompressionSuffix'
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
    plan = read(WORK + 'compression-suffix-component-plan.json')
    modules = plan['modules']
    prior, codec = read(PRIOR), read(CODEC)
    assert prior['passed'] and codec['passed'] and codec['completeR104a1']
    known = prior['sourceSha256'] | prior['prerequisiteSourceSha256'] | codec['sourceSha256'] | codec['prerequisiteSourceSha256']
    verify(known)
    verify(prior['reservedSourceSha256'])
    verify(prior['toolchainConfigurationSha256'])
    sources, evidence, records, memory, names = {}, {}, {}, {}, []
    for module in modules:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M), module
        namespace, = re.findall(r'^namespace (\S+)', source, re.M)
        names += [namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M)]
        sources[path] = digest(path)
        record = records[module] = read(CHECKS + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0 and record['memoryCapMiB'] == 2048, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path]
        verify({'lean/' + name + '.lean': value for name, value in record['projectDependencySha256'].items()})
        for suffix in ('.json', '.log'):
            evidence[CHECKS + module + suffix] = digest(CHECKS + module + suffix)
        memory_path = CHECKS + module + '-windows-memory.json'
        if (ROOT / memory_path).exists():
            budget = memory[module] = read(memory_path)
            assert budget['exitCode'] == 0 and budget['windowsJobMemoryCapMiB'] == 2048
            assert budget['peakJobMemoryMiB'] < 2051
            evidence[memory_path] = digest(memory_path)
    assert len(names) == len(set(names)) == 110 and len(modules) == 67
    assert names == plan['names']
    audit = ''.join('import ' + module + '\n' for module in modules)
    audit += '\n' + ''.join('#print axioms ' + name + '\n' for name in names)
    audit_path = 'lean/' + AUDIT + '.lean'
    if mode == 'prepare':
        (ROOT / audit_path).write_text(audit, encoding='utf8')
    else:
        assert (ROOT / audit_path).read_text(encoding='utf8') == audit
    sources[audit_path] = digest(audit_path)
    closure, graph = dependency_order(modules)
    assert 'SubgroupHost57' not in closure
    prerequisites = {}
    for module in closure:
        if module not in modules:
            path = 'lean/' + module + '.lean'
            assert path in known and digest(path) == known[path], path
            prerequisites[path] = known[path]
    files = [WORK + name for name in ['compression-suffix-component-plan.json',
        'compression-literal-header-plan.json', 'compression-literal-header-frozen.json',
        'compression-literal-headers-complete.json', 'compression-header-group-memory-interruption.json',
        'prepare_compression_suffix_layout.py', 'prepare_compression_header_cases.py',
        'run_compression_header_cases.py', 'prepare_compression_literal_headers.py',
        'run_compression_literal_headers.py', 'run_compression_suffix_source.py', 'run_compression_limited.py',
        'checkpoint_compression_suffix.py']]
    development = {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
                   for folder in ['compression-suffix-development', 'compression-header-group-attempt']
                   for p in sorted((ROOT / WORK / folder).glob('*')) if p.is_file()}
    export = read(WORK + 'compression-admission-export-plan.json')
    assert digest(export['archive']) == export['archiveSha256']
    prepared_export = {key: export[key] for key in ['name', 'archive', 'archiveSha256', 'sourceFiles', 'files', 'bytes',
                       'requestedServer', 'requestedDirectory', 'requestedMaximumCompilers']}
    planned_sources = {'lean/CompressionSuffixAdmission' + str(depth).zfill(2) + '.lean':
                       digest('lean/CompressionSuffixAdmission' + str(depth).zfill(2) + '.lean')
                       for depth in range(2, 45)}
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                sourceCheckEvidenceSha256=evidence, retainedEvidenceSha256={path: digest(path) for path in files},
                developmentEvidenceSha256=development, preparedUncheckedSourceSha256=planned_sources,
                preparedExport=prepared_export, reservedSourceSha256=prior['reservedSourceSha256'],
                toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
                priorReceiptSha256={path: digest(path) for path in [PRIOR, CODEC]})
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(modules), prerequisites=len(prerequisites))))
        return
    assert read(SEED) == seed
    query = read(CHECKS + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation'] and query['memoryCapMiB'] == 2048
    assert query['sourceSha256'] == sources[audit_path]
    query_memory = read(CHECKS + AUDIT + '-windows-memory.json')
    assert query_memory['exitCode'] == 0 and query_memory['windowsJobMemoryCapMiB'] == 2048
    log = (ROOT / (CHECKS + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axiom_map = {}
    for name, raw in found:
        axioms = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
        assert axioms <= ALLOWED_AXIOMS, (name, axioms)
        axiom_map[name] = sorted(axioms)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
        pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3', modules=modules,
        theorems=len(names), theoremNames=names, **seed, sourceCompilation=records,
        sourceCompilerSeconds=round(sum(record['seconds'] for record in records.values()), 3),
        windowsMemoryEvidence=memory, exactNameAxiomQuery=query, exactNameQueryMemory=query_memory,
        axiomDependencies=axiom_map, projectImportGraph=graph,
        queryEvidenceSha256={CHECKS + AUDIT + suffix: digest(CHECKS + AUDIT + suffix)
                             for suffix in ('.json', '.log', '-windows-memory.json')},
        freshCombinedExactNameQuery=True, freshComponentSourceBuild=True, freshCombinedSourceBuild=False,
        sourceDerivedTwoByteGap=True, actualHeaderInputsKernelChecked=52,
        headerAlignmentConditionsKernelChecked=88, suffixStagesChecked=[1], suffixStagesRemaining=list(range(2, 45)),
        cachedProfileValuesUsedAsProofPremises=False, nativeCodeChanged=False, nativeCodeExecuted=False,
        completeR104a2=False, completeR104a=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
        next='Finish remaining suffix stages and compose their source-derived strict score laws with recovery.',
        sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    if mode == 'finish':
        write(RECEIPT, receipt)
    else:
        previous = read(RECEIPT)
        for key in ('recordedAtUtc', 'sourceCheckpointCommit'):
            receipt[key] = previous[key]
        assert receipt == previous
    print(json.dumps(dict(passed=True, verified=mode == 'verify', componentOnly=True, completeR104a2=False,
                         endpoints=len(names), modules=len(modules), prerequisites=len(prerequisites),
                         sourceCompilerSeconds=receipt['sourceCompilerSeconds'], querySeconds=query['seconds'])))


if __name__ == '__main__':
    main()

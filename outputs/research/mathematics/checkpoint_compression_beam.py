"""Checked R10.4a2 component; keep profile-origin/complete-admission gate open."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
WORK = 'outputs/research/mathematics/paper-p1-p15-source/'
CODEC = 'docs/benchmarks/lzss-program-source-checkpoint.json'
FOUNDATION = 'docs/benchmarks/foundational-paper-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/compression-beam-component-source-checkpoint.json'
SEED = 'outputs/research/mathematics/compression-beam-seed.json'
MODULES = ['CompressionMinima', 'CompressionRank', 'CompressionScore', 'CompressionBeam',
           'CompressionLengthModel', 'CompressionFixtureChecks',
           *['CompressionFixtureChunk' + str(i).zfill(2) for i in range(11)], 'CompressionSeparation']
AUDIT = 'AuditCompressionBeamComponent'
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
    codec, foundation = read(CODEC), read(FOUNDATION)
    assert codec['passed'] and codec['completeR104a1'] and foundation['passed']
    known = codec['sourceSha256'] | codec['prerequisiteSourceSha256'] | foundation['sourceSha256']
    verify(known)
    verify(codec['reservedSourceSha256'])
    verify(codec['toolchainConfigurationSha256'])
    names, sources, checks, records = [], {}, {}, {}
    for module in MODULES:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M), module
        namespace, = re.findall(r'^namespace (\S+)', source, re.M)
        names += [namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M)]
        sources[path] = digest(path)
        record = records[module] = read(WORK + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0 and record['memoryCapMiB'] == 2048, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path]
        verify({'lean/' + name + '.lean': value for name, value in record['projectDependencySha256'].items()})
        for suffix in ('.json', '.log'):
            checks[WORK + module + suffix] = digest(WORK + module + suffix)
    assert len(names) == len(set(names)) == 80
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
    prerequisites = {}
    for name in closure:
        if name not in MODULES:
            path = 'lean/' + name + '.lean'
            assert path in known and digest(path) == known[path], path
            prerequisites[path] = known[path]
    raw = read('outputs/research/mathematics/compression-static-lengths.json')
    assert raw['passed'] and raw['pureStaticCompression'] and not raw['kernelCertificate']
    verify(raw['sourceSha256'])
    channel_summary = {}
    for channel, evidence in raw['channels'].items():
        gaps = []
        assert evidence['passed'] and len(evidence['stages']) == 44
        for stage in evidence['stages']:
            totals = [sum((value // 16 + 1) * 16 if channel == 'cbc' else value
                          for value in item['rawLengths']) for item in stage['candidates']]
            target_total = totals[stage['targetPosition']]
            gaps.extend(value - target_total for index, value in enumerate(totals) if index != stage['targetPosition'])
            assert stage['minimumCount'] == 1 and stage['earlierMinimumRank'] == 0
        assert evidence['queries'] == 185900
        channel_summary[channel] = dict(queries=evidence['queries'], minimumTotalGap=min(gaps),
                                        all44PrefixesUnique=True)
    assert channel_summary['stream']['minimumTotalGap'] == 130
    assert channel_summary['cbc']['minimumTotalGap'] == 112
    chunks = read('outputs/research/mathematics/compression-fixture-chunks-complete.json')
    assert chunks['passed'] and chunks['kernelDecide'] and not chunks['exactProfileOriginProved']
    verify({'lean/' + name + '.lean': value for name, value in chunks['sourceSha256'].items()})
    evidence = ['outputs/research/mathematics/' + name for name in [
        'compression-static-lengths.json', 'compression-fixture-proof-plan.json', 'compression-fixture-frozen.json',
        'compression-fixture-chunks-complete.json', 'compression_length_fixture.py',
        'prepare_compression_fixture_proofs.py', 'run_compression_fixture_chunks.py',
        'run_compression_source.py', 'checkpoint_compression_beam.py']]
    development = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest()
                   for path in sorted((ROOT / 'outputs/research/mathematics/compression-development').glob('*'))}
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                sourceCheckEvidenceSha256=checks, retainedEvidenceSha256={path: digest(path) for path in evidence},
                developmentEvidenceSha256=development,
                nativeSourceSha256=raw['sourceSha256'] | {path: digest(path) for path in
                    ['CSharp/Set7/Solution7_51.cs', 'CSharp/Set7/LzssManual.cs']},
                priorReceiptSha256={path: digest(path) for path in [CODEC, FOUNDATION]},
                reservedSourceSha256=codec['reservedSourceSha256'],
                toolchainConfigurationSha256=codec['toolchainConfigurationSha256'])
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(MODULES), prerequisites=len(prerequisites))))
        return
    assert read(SEED) == seed
    query = read(WORK + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation'] and query['memoryCapMiB'] == 2048
    assert query['sourceSha256'] == sources[audit_path]
    log = (ROOT / (WORK + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {}
    for name, raw_axioms in found:
        actual = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw_axioms))
        assert actual <= ALLOWED_AXIOMS, (name, actual)
        axioms[name] = sorted(actual)
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
                   pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3', modules=MODULES,
                   theoremNames=names, theorems=len(names), **seed,
                   projectImportGraph=graph, sourceCompilation=records, exactNameAxiomQuery=query,
                   axiomDependencies=axioms,
                   queryEvidenceSha256={WORK + AUDIT + suffix: digest(WORK + AUDIT + suffix) for suffix in ('.json', '.log')},
                   sourceCompilerSeconds=round(sum(record['seconds'] for record in records.values()), 3),
                   freshCombinedExactNameQuery=True, freshComponentSourceBuild=True, freshCombinedSourceBuild=False,
                   externalLibraryArtifactsReused=True, prerequisiteSourceChecksReusedByExactHash=True,
                   fixtureRows=44, fixtureProfiles=2860, fixtureRawLengthValues=185900,
                   fixtureChannels=2, fixtureQueriesPerChannel=185900,
                   fixtureChannelSummary=channel_summary,
                   fixtureNumericSeparationKernelChecked=True, exactFixtureProfileOriginProved=False,
                   pureMathematicalPythonExecuted=True, protocolRunnersImported=False,
                   encryptionExecuted=False, nativeCodeChanged=False,
                   completeR104a2=False, completeR104a=False, completeA6e2=False,
                   completeMathematics=False, completeGoal=False,
                   remainingGate='Close exact admission/transport of the concrete full certificate to the computed manual request/compressor profile; numeric-table facts alone do not close that origin claim.',
                   csharpReferenceBoundary='List.Sort may reorder equal scores; generic first-eight equivalence fails without stable ordering. Unique minima are permutation-safe, as in the measured teaching fixture. No host source was edited.',
                   sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip())
    if mode == 'finish':
        write(RECEIPT, receipt)
    else:
        previous = read(RECEIPT)
        for key in ('recordedAtUtc', 'sourceCheckpointCommit'):
            receipt[key] = previous[key]
        assert receipt == previous
    print(json.dumps(dict(passed=True, verified=mode == 'verify', componentOnly=True, completeR104a2=False,
                         endpoints=len(names), modules=len(MODULES), prerequisites=len(prerequisites),
                         sourceCompilerSeconds=receipt['sourceCompilerSeconds'], querySeconds=query['seconds'])))


if __name__ == '__main__':
    main()

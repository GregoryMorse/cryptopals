"""Complete R10.1 source/name checkpoint; never import native challenge code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'scripts'))
from build_lean_serial import dependency_order
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES

WORK = 'outputs/research/mathematics/'
BASE = 'outputs/research/subgroup57/'
RECEIPT = 'docs/benchmarks/curve-arithmetic-model-source-checkpoint.json'
SEED = WORK + 'arithmetic-model-seed.json'
AUDIT = 'AuditCurveArithmeticModelCheckpoint'
COMPONENTS = [
    'docs/benchmarks/curve-arithmetic-primitives-source-checkpoint.json',
    'docs/benchmarks/curve-arithmetic-controls-source-checkpoint.json',
    'docs/benchmarks/curve-arithmetic-profile-source-checkpoint.json',
]
R9 = 'docs/benchmarks/curve-counter-parameters-source-checkpoint.json'
ADDITIONS = ['CurveArithmeticPreparationModel', 'CurveArithmeticSeaEnvelope']
TRACES = {
    'classical_public_price': ('CurveArithmeticClassicalEnvelope', 'certificate'),
    'preparation_quotient': ('CurveArithmeticPreparationModel', 'quotientCertificate'),
    'preparation_j_unit': ('CurveArithmeticPreparationModel', 'jUnitCertificate'),
    'preparation_basis': ('CurveArithmeticPreparationModel', 'basisCertificate'),
    'sea_default_public_price': ('CurveArithmeticSeaEnvelope', 'defaultCertificate'),
    'sea_supplied_public_price': ('CurveArithmeticSeaEnvelope', 'suppliedCertificate'),
}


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
    components = [read(path) for path in COMPONENTS]
    assert all(item['passed'] and not item['completeR101'] for item in components)
    r9 = read(R9)
    assert r9['passed'] and r9['completeR9']
    modules = list(dict.fromkeys(name for item in components for name in item['modules'])) + ADDITIONS
    definitions = list(dict.fromkeys(name for item in components for name in item.get('definitionOnlyModules', [])))
    assert len(modules) == len(set(modules)) == 25
    assert set(definitions) == {'CurveArithmeticPriceInventory', 'CurveArithmeticExpressionEngine'}
    names, sources, records, checks, failures, baseline_pins = [], {}, {}, {}, [], {}
    for module in modules + definitions:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M), module
        declared = re.findall(r'^theorem (\w+)', source, re.M)
        assert bool(declared) == (module in modules), module
        names.extend('Cryptopals.' + module + '.' + name for name in declared)
        sources[path] = digest(path)
        record = records[module] = read(BASE + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path], module
        for suffix in ('.json', '.log'):
            checks[BASE + module + suffix] = digest(BASE + module + suffix)
        if record['memoryCapMiB'] <= 2048:
            continue
        if module in ('CurveArithmeticClassicalEnvelope', 'CurveArithmeticSeaEnvelope'):
            basis_path = WORK + ('classical' if module.endswith('ClassicalEnvelope') else 'sea') + '-envelope-initial-memory-basis.json'
            basis = read(basis_path)
            verify(basis['sourceAndEvidenceSha256'])
            closure, _ = dependency_order([module])
            assert set(basis['baselineClosure']) <= set(closure)
            assert basis['initialCapMiB'] == 3072 and record['memoryCapMiB'] >= 3072
            baseline_pins[basis_path] = digest(basis_path)
            if record['memoryCapMiB'] > 3072:
                prefix = WORK + 'arithmetic-model-source-retry-' + module + '-' + sources[path][:12] + '-3072-attempt'
                failed = read(prefix + '.json')
                assert failed['exitCode'] and failed['memoryCapMiB'] == 3072
                assert failed['sourceStableDuringCompilation'] and failed['sourceSha256'] == sources[path]
                assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
                failures.append(dict(record=failed, recordPath=prefix + '.json', logPath=prefix + '.log'))
                for suffix in ('.json', '.log'):
                    checks[prefix + suffix] = digest(prefix + suffix)
        else:
            prefix = WORK + 'observation-' + module + '-' + sources[path][:12] + '-2048-attempt'
            failed = read(prefix + '.json')
            assert failed['exitCode'] and failed['memoryCapMiB'] == 2048
            assert failed['sourceStableDuringCompilation'] and failed['sourceSha256'] == sources[path]
            assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
            failures.append(dict(record=failed, recordPath=prefix + '.json', logPath=prefix + '.log'))
            for suffix in ('.json', '.log'):
                checks[prefix + suffix] = digest(prefix + suffix)
    assert len(names) == len(set(names)) == 304
    traces, trace_pins, literal_checks = {}, {}, ''
    for tag, (module, certificate) in TRACES.items():
        path = WORK + 'expression-bound-' + tag + '.json'
        trace = traces[tag] = read(path)
        assert trace['coefficient'].isdigit() and isinstance(trace['degree'], int)
        assert set(trace['rules']) <= set(names), (tag, set(trace['rules']) - set(names))
        trace_pins[path] = digest(path)
        target = 'Cryptopals.' + module + '.' + certificate
        literal_checks += f'example : {target}.coefficient = {trace["coefficient"]} := rfl\n'
        literal_checks += f'example : {target}.degree = {trace["degree"]} := rfl\n'
    sea_coefficient = str(max(int(traces[tag]['coefficient']) for tag in
                              ['sea_default_public_price', 'sea_supplied_public_price']))
    sea_degree = max(traces[tag]['degree'] for tag in
                     ['sea_default_public_price', 'sea_supplied_public_price'])
    literal_checks += ('example : Cryptopals.CurveArithmeticSeaEnvelope.coefficient = ' + sea_coefficient + ' := rfl\n'
                       'example : Cryptopals.CurveArithmeticSeaEnvelope.degree = ' + str(sea_degree) + ' := rfl\n')
    audit_source = ''.join('import ' + name + '\n' for name in modules + definitions)
    audit_source += '\n' + ''.join('#print axioms ' + name + '\n' for name in names) + '\n' + literal_checks
    audit_path = 'lean/' + AUDIT + '.lean'
    if mode == 'prepare':
        (ROOT / audit_path).write_text(audit_source, encoding='utf8')
    else:
        assert (ROOT / audit_path).read_text(encoding='utf8') == audit_source
    sources[audit_path] = digest(audit_path)
    closure, _ = dependency_order(modules + definitions)
    assert 'SubgroupHost57' not in closure
    known = {}
    for item in [*components, r9]:
        known.update(item['prerequisiteSourceSha256'])
        known.update(item['sourceSha256'])
    prerequisites = {}
    for module in closure:
        if module in modules + definitions:
            continue
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
    frontier_path = WORK + 'arithmetic-primitive-frontier.json'
    frontier = read(frontier_path)
    assert len(frontier['roots']) == 4 and frontier['candidateCount'] == 143
    dispositions = {row['target']: row for batch in ('B', 'C') for row in components[1]['sourceTargetMap'][batch]}
    special_path = WORK + 'arithmetic-special-producer-map.json'
    dispositions.update(read(special_path)['candidateDispositions'])
    assert set(dispositions) == set(frontier['candidateCostLeaves'])
    assert len(dispositions) == 143
    semantic_map = dict(
        originalPublicRoots=frontier['roots'], originalCandidateDispositions=dispositions,
        classicalWitness='Cryptopals.CurveArithmeticClassicalEnvelope.price_bound',
        signedClassicalWitness='Cryptopals.CurveArithmeticClassicalEnvelope.original_signed_price_bound',
        generalSeaWitness='Cryptopals.CurveArithmeticSeaEnvelope.original_price_bound',
        canonicalSeaWitness='Cryptopals.CurveArithmeticSeaEnvelope.canonical_price_bound',
        exactInputProfile='Cryptopals.CurveArithmeticOriginalSizeProfile.entry_bounds',
        completeCostProducerReceipt=R9,
        guarantee='Uniform source-price kernel theorems plus the exact original-input profile and R9 execution-to-price laws provide semantic coverage. Definition traversal and construction traces corroborate these theorems; neither substitutes for them.',
        noObservedFeeOrIntermediateSizePremise=True,
        rawAndEffectiveMatchingSeparate=True,
        numericPowerAndExponentBitsSeparate=True,
        hostRuntimeOrAllocatorCertified=False,
        nativeDomain=r9['nativeDomain'],
        nativeEvidenceReusedFrom=R9,
    )
    map_path = WORK + 'arithmetic-model-source-map.json'
    if mode == 'prepare':
        write(map_path, semantic_map)
    else:
        assert read(map_path) == semantic_map
    evidence = {path: digest(path) for path in [frontier_path, special_path, map_path,
                                               Path(__file__).resolve().relative_to(ROOT).as_posix()]}
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                sourceCheckEvidenceSha256=checks, traceEvidenceSha256=trace_pins,
                modelMapEvidenceSha256=evidence, initialMemoryBasisSha256=baseline_pins,
                priorReceiptSha256={path: digest(path) for path in [*COMPONENTS, R9]},
                reservedSourceSha256=components[0]['reservedSourceSha256'],
                toolchainConfigurationSha256=components[0]['toolchainConfigurationSha256'])
    verify(seed['reservedSourceSha256'])
    verify(seed['toolchainConfigurationSha256'])
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(modules))))
        return
    assert read(SEED) == seed
    query = read(BASE + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == sources[audit_path] and query['memoryCapMiB'] >= 3072
    log = (ROOT / (BASE + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {name: sorted(part.strip() for part in body.split(',') if part.strip()) for name, body in found}
    assert all(set(items) <= ALLOWED_AXIOMS for items in axioms.values())
    query_pins = {BASE + AUDIT + suffix: digest(BASE + AUDIT + suffix) for suffix in ('.json', '.log')}
    if query['memoryCapMiB'] > 3072:
        prefix = WORK + 'arithmetic-model-query-' + query['sourceSha256'][:12] + '-3072-attempt'
        failed = read(prefix + '.json')
        assert failed['exitCode'] and failed['memoryCapMiB'] == 3072
        assert failed['sourceStableDuringCompilation'] and failed['sourceSha256'] == query['sourceSha256']
        assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
        for suffix in ('.json', '.log'):
            query_pins[prefix + suffix] = digest(prefix + suffix)
    core = dict(passed=True, pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
                modules=modules, definitionOnlyModules=definitions, theoremNames=names, theorems=len(names), **seed,
                sourceCompilation=records, sourceMemoryFailures=failures, exactNameAxiomQuery=query,
                queryEvidenceSha256=query_pins, axiomDependencies=axioms,
                publicPriceMap=semantic_map, sourceChecksReusedByExactHash=True,
                freshCombinedExactNameQuery=True, freshCombinedSourceBuild=False,
                inputIndependentWitnesses={tag: {'coefficient': r['coefficient'], 'degree': r['degree']}
                                          for tag, r in traces.items()},
                unifiedSeaWitness={'coefficient': sea_coefficient, 'degree': sea_degree},
                nativeDomain=r9['nativeDomain'], nativeEvidence=r9['nativeEvidence'],
                nativeEvidencePolicy='No native source changed or ran. Reuse only the exact R9 source/checker/receipt closures; this is not a host runtime or allocator certification.',
                completeOriginalSizeProfile=True, completeClassicalPriceBound=True, completeSeaPriceBound=True,
                completePrimitiveCoverage=True, completeR101=True, completeA6e2=False, completeGoal=False,
                registeredCombinedEndpoints=8691,
                scope='Complete fixed arithmetic model and all four original-input source-price conversions. R10.2/R10.3 still export asymptotic/cardinality compositions and compare literature models. R10.4 audits every required paper subset; R11 is the fresh combined source release. No physical allocator/runtime or unproved distribution law is certified.')
    if mode == 'finish':
        write(RECEIPT, dict(recordedAtUtc=datetime.now(UTC).isoformat(),
              sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(), **core))
    else:
        actual = read(RECEIPT)
        assert all(actual[key] == value for key, value in core.items())
        for pins in seed.values():
            verify(pins)
        verify(actual['queryEvidenceSha256'])
    print(json.dumps(dict(passed=True, verified=mode == 'verify', endpoints=len(names), completeR101=True)))


if __name__ == '__main__':
    main()

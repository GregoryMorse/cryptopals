"""Checkpoint checked size/profile laws; exclude the unfinished price envelope."""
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

MODULES = ['CurveArithmeticExpressionRules', 'CurveArithmeticSizeProfile',
           'CurveArithmeticBitRelations', 'CurveArithmeticOriginalSizeProfile',
           'CurveArithmeticLinearBridge', 'CurveArithmeticRegisterModel',
           'CurveArithmeticClassicalEnvelope']
DEFINITION_ONLY = ['CurveArithmeticExpressionEngine']
AUDIT = 'AuditCurveArithmeticProfileCheckpoint'
PRIOR = 'docs/benchmarks/curve-arithmetic-controls-source-checkpoint.json'
R9 = 'docs/benchmarks/curve-counter-parameters-source-checkpoint.json'
PRIMITIVES = 'docs/benchmarks/curve-arithmetic-primitives-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/curve-arithmetic-profile-source-checkpoint.json'
WORK = 'outputs/research/mathematics/'
BASE = 'outputs/research/subgroup57/'
SEED = WORK + 'arithmetic-profile-seed.json'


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
    assert prior['passed'] and not prior['completeR101']
    for key in ('sourceSha256', 'prerequisiteSourceSha256',
                'reservedSourceSha256', 'toolchainConfigurationSha256'):
        verify(prior[key])
    names, sources, checks, records, failures = [], {}, {}, {}, []
    for module in MODULES + DEFINITION_ONLY:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M), module
        declared = re.findall(r'^theorem (\w+)', source, re.M)
        assert bool(declared) == (module in MODULES), module
        names.extend('Cryptopals.' + module + '.' + name for name in declared)
        sources[path] = digest(path)
        record = records[module] = read(BASE + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path], module
        for suffix in ('.json', '.log'):
            checks[BASE + module + suffix] = digest(BASE + module + suffix)
        if record['memoryCapMiB'] > 2048 and module != 'CurveArithmeticClassicalEnvelope':
            prefix = WORK + 'observation-' + module + '-' + sources[path][:12] + '-2048-attempt'
            failure = read(prefix + '.json')
            assert failure['exitCode'] and failure['memoryCapMiB'] == 2048
            assert failure['sourceStableDuringCompilation'] and failure['sourceSha256'] == sources[path]
            assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
            failures.append(dict(record=failure, recordPath=prefix + '.json', logPath=prefix + '.log'))
            for suffix in ('.json', '.log'):
                checks[prefix + suffix] = digest(prefix + suffix)
    assert len(names) == len(set(names))
    audit_source = ''.join('import ' + module + '\n' for module in MODULES + DEFINITION_ONLY)
    audit_source += '\n' + ''.join('#print axioms ' + name + '\n' for name in names)
    trace_path = WORK + 'expression-bound-classical_public_price.json'
    trace = read(trace_path)
    assert trace['degree'] == 14 and trace['coefficient'].isdigit()
    assert len(trace['coefficient']) == 69 and 0 < trace['nodes'] <= 20000
    audit_source += ('\nexample : Cryptopals.CurveArithmeticClassicalEnvelope.certificate.degree = 14 := rfl\n'
                     'example : Cryptopals.CurveArithmeticClassicalEnvelope.certificate.coefficient = ' +
                     trace['coefficient'] + ' := rfl\n')
    audit_path = ROOT / 'lean' / (AUDIT + '.lean')
    if mode == 'prepare':
        audit_path.write_text(audit_source, encoding='utf8')
    else:
        assert audit_path.read_text(encoding='utf8') == audit_source
    sources[audit_path.relative_to(ROOT).as_posix()] = digest(audit_path.relative_to(ROOT).as_posix())
    closure, _ = dependency_order(MODULES + DEFINITION_ONLY)
    assert 'SubgroupHost57' not in closure and 'CurveArithmeticSeaEnvelope' not in closure
    r9 = read(R9)
    assert r9['passed'] and r9['completeR9']
    primitives = read(PRIMITIVES)
    assert primitives['passed'] and not primitives['completeR101']
    known = (prior['sourceSha256'] | prior['prerequisiteSourceSha256'] |
             r9['sourceSha256'] | r9['prerequisiteSourceSha256'] |
             primitives['sourceSha256'] | primitives['prerequisiteSourceSha256'])
    prerequisites = {}
    for module in closure:
        if module in MODULES + DEFINITION_ONLY:
            continue
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
    basis_path = WORK + 'classical-envelope-initial-memory-basis.json'
    basis = read(basis_path)
    verify(basis['sourceAndEvidenceSha256'])
    assert set(basis['baselineClosure']) <= set(closure)
    assert basis['initialCapMiB'] == 3072
    assert records['CurveArithmeticClassicalEnvelope']['memoryCapMiB'] == basis['initialCapMiB']
    evidence = {basis_path: digest(basis_path), __file_path(): digest(__file_path()),
                trace_path: digest(trace_path)}
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                priorReceiptSha256={PRIOR: digest(PRIOR), R9: digest(R9), PRIMITIVES: digest(PRIMITIVES)},
                reservedSourceSha256=prior['reservedSourceSha256'],
                toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
                sourceCheckEvidenceSha256=checks, profileEvidenceSha256=evidence)
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(MODULES),
                              definitionOnlyModules=len(DEFINITION_ONLY))))
        return
    assert read(SEED) == seed
    query = read(BASE + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == sources['lean/' + AUDIT + '.lean']
    assert query['memoryCapMiB'] == basis['initialCapMiB']
    log = (ROOT / (BASE + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {name: sorted(item.strip() for item in body.split(',') if item.strip())
              for name, body in found}
    assert all(set(items) <= ALLOWED_AXIOMS for items in axioms.values())
    query_pins = {BASE + AUDIT + suffix: digest(BASE + AUDIT + suffix) for suffix in ('.json', '.log')}
    core = dict(passed=True, pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
                modules=MODULES, definitionOnlyModules=DEFINITION_ONLY,
                theorems=len(names), theoremNames=names, **seed,
                sourceCompilation=records, sourceMemoryFailures=failures,
                exactNameAxiomQuery=query, queryEvidenceSha256=query_pins,
                queryInitialMemoryBasis=basis_path,
                queryMemoryPolicy='3072 MiB from a pinned unchanged 2048-failed import baseline; not an exact-target 2048 MiB attempt.',
                axiomDependencies=axioms,
                finalRetainedSourceCompilerSeconds=round(sum(row['seconds'] for row in records.values()), 3),
                activeDevelopmentSeconds=None, completeOriginalSizeProfile=True,
                completeClassicalPriceBound=True, classicalCoefficient=trace['coefficient'], classicalDegree=14,
                completePrimitiveCoverage=False, completeBatchE=False, completeR101=False,
                completeA6e2=False, completeGoal=False, registeredCombinedEndpoints=8691,
                excludedDraftModules=['CurveArithmeticSeaEnvelope'],
                scope='Original multivariate input sizes, actual entry-height/matching joins, elementary width laws, explicit linear transport and complete uniform classical/signed price bounds. Classical witnesses are checked closed numerals with degree 14. The complete SEA application remains an excluded draft. Full four-price semantic primitive coverage, R10.1 acceptance and end-to-end asymptotic/cardinality composition remain open.')
    if mode == 'finish':
        write(RECEIPT, dict(recordedAtUtc=datetime.now(UTC).isoformat(),
              sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(), **core))
    else:
        actual = read(RECEIPT)
        assert all(actual[key] == value for key, value in core.items())
        for key in ('sourceSha256', 'prerequisiteSourceSha256', 'priorReceiptSha256',
                    'sourceCheckEvidenceSha256', 'profileEvidenceSha256', 'queryEvidenceSha256',
                    'reservedSourceSha256', 'toolchainConfigurationSha256'):
            verify(actual[key])
    print(json.dumps(dict(passed=True, verified=mode == 'verify', endpoints=len(names),
                          completeOriginalSizeProfile=True, completeR101=False)))


def __file_path():
    return Path(__file__).resolve().relative_to(ROOT).as_posix()


if __name__ == '__main__':
    main()

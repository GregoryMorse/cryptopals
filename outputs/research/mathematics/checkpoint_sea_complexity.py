"""R10.3 source/name checkpoint with explicit literature-transfer boundaries."""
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
MODULES = ['SEAComplexityInputSizes', 'SEAOriginalComplexity', 'SEAComplexityFamilies']
AUDIT = 'AuditSEAComplexityCheckpoint'
MODEL = 'docs/benchmarks/curve-arithmetic-model-source-checkpoint.json'
CLASSICAL = 'docs/benchmarks/schoof-complexity-source-checkpoint.json'
R9 = 'docs/benchmarks/curve-counter-parameters-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/sea-complexity-source-checkpoint.json'
SEED = WORK + 'sea-complexity-seed.json'
BASIS = WORK + 'sea-envelope-initial-memory-basis.json'
CLAIMS = WORK + 'sea-faster-claims.json'


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


def memory_evidence(module, record, sources, evidence):
    if module == MODULES[0]:
        assert record['memoryCapMiB'] == 2048
        return
    basis = read(BASIS)
    closure, _ = dependency_order(MODULES if module == AUDIT else [module])
    assert set(basis['baselineClosure']) <= set(closure)
    assert basis['initialCapMiB'] == 3072
    assert record['memoryCapMiB'] in (3072, 4096)
    if record['memoryCapMiB'] > 3072:
        prefix = WORK + 'sea-complexity-' + module + '-' + sources['lean/' + module + '.lean'][:12] + '-3072-attempt'
        failed = read(prefix + '.json')
        assert failed['exitCode'] and failed['sourceStableDuringCompilation']
        assert failed['sourceSha256'] == record['sourceSha256'] and failed['memoryCapMiB'] == 3072
        assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
        evidence.update({prefix + ext: digest(prefix + ext) for ext in ('.json', '.log')})


def main():
    mode = sys.argv[1]
    assert mode in ('prepare', 'finish', 'verify')
    prior_paths = [MODEL, CLASSICAL, R9]
    priors = [read(path) for path in prior_paths]
    assert all(item['passed'] and not item['completeGoal'] for item in priors)
    assert priors[0]['completeR101'] and priors[1]['completeR102'] and priors[2]['completeR9']
    for item in priors:
        for key in ('sourceSha256', 'prerequisiteSourceSha256',
                    'reservedSourceSha256', 'toolchainConfigurationSha256'):
            verify(item[key])
    basis = read(BASIS)
    verify(basis['sourceAndEvidenceSha256'])
    names, sources, checks, records = [], {}, {}, {}
    for module in MODULES:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M), module
        declared = re.findall(r'^theorem (\w+)', source, re.M)
        assert declared
        names.extend('Cryptopals.' + module + '.' + name for name in declared)
        sources[path] = digest(path)
        record = records[module] = read(BASE + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path], module
        memory_evidence(module, record, sources, checks)
        for ext in ('.json', '.log'):
            checks[BASE + module + ext] = digest(BASE + module + ext)
    assert len(names) == len(set(names))
    audit_source = ''.join('import ' + module + '\n' for module in MODULES)
    audit_source += '\n' + ''.join('#print axioms ' + name + '\n' for name in names)
    audit_path = 'lean/' + AUDIT + '.lean'
    if mode == 'prepare':
        (ROOT / audit_path).write_text(audit_source, encoding='utf8')
    else:
        assert (ROOT / audit_path).read_text(encoding='utf8') == audit_source
    sources[audit_path] = digest(audit_path)
    closure, _ = dependency_order(MODULES)
    assert 'SubgroupHost57' not in closure
    known = {}
    for item in priors:
        known.update(item['prerequisiteSourceSha256'])
        known.update(item['sourceSha256'])
    prerequisites = {}
    for module in closure:
        if module in MODULES:
            continue
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
    claims = read(CLAIMS)
    expected_claims = ['S95-classical', 'S95-eigenvalue', 'E97-expected-fast',
                       'E97-modular-equations', 'E97-recompute',
                       'atkin-candidate-completion', 'point-and-root-availability']
    assert [row['id'] for row in claims['claims']] == expected_claims
    for row in claims['claims']:
        assert all(row.get(key) for key in ['source', 'claim', 'arithmeticModel',
                                          'additionalPremises', 'implementedStatus', 'bothObservationPolicies'])
    assert claims['implementedGuarantee']['fastSuccessPremises'] == []
    assert claims['implementedGuarantee']['radiusDegree'] == 29
    assert claims['implementedGuarantee']['canonicalDefaultFieldBitDegree'] == 58
    failures = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
                for path in sorted((ROOT / WORK).glob('sea-complexity-*-development.*'))}
    self_path = Path(__file__).resolve().relative_to(ROOT).as_posix()
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                sourceCheckEvidenceSha256=checks, developmentEvidenceSha256=failures,
                checkpointScriptSha256={self_path: digest(self_path)},
                literatureComparisonSha256={CLAIMS: digest(CLAIMS)},
                initialMemoryBasisSha256={BASIS: digest(BASIS)},
                priorReceiptSha256={path: digest(path) for path in prior_paths},
                reservedSourceSha256=priors[0]['reservedSourceSha256'],
                toolchainConfigurationSha256=priors[0]['toolchainConfigurationSha256'])
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(MODULES))))
        return
    assert read(SEED) == seed
    query = read(BASE + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == sources[audit_path]
    query_pins = {BASE + AUDIT + ext: digest(BASE + AUDIT + ext) for ext in ('.json', '.log')}
    memory_evidence(AUDIT, query, sources, query_pins)
    log = (ROOT / (BASE + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axiom_map = {}
    for name, raw in found:
        axioms = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
        assert axioms <= ALLOWED_AXIOMS, (name, axioms)
        axiom_map[name] = sorted(axioms)
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        toolchain='leanprover/lean4:v4.35.0-rc3',
        modules=MODULES, theorems=len(names), theoremNames=names,
        axiomDependencies=axiom_map, **seed, exactNameAxiomQuery=query, sourceCompilation=records,
        queryEvidenceSha256=query_pins, freshCombinedExactNameQuery=True,
        freshCombinedSourceBuild=False, prerequisiteSourceChecksReusedByExactHash=True,
        nativeEvidenceReusedFrom=R9, nativeCodeChanged=False, nativeCodeExecuted=False,
        sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        concreteCoefficient=priors[0]['unifiedSeaWitness']['coefficient'], degree=29,
        generalBound='C*(R+1)^29; C*2^29*R^29 for every original input radius R>=1',
        canonicalDefaultBound='C*(v+r+c+6)^29*(p.size+1)^58 under canonical widths and bounded verification/rounds/cap',
        canonicalSuppliedBound='C*(m+w+s+8)^29*(p.size+1)^(29*d) under explicit effective/raw-width/settings growth, d>=1',
        actualReport='SEAOriginalGeneratedEntry.compute, work+retained; result .ok value with value.1 actual Nat.card',
        policies=claims['implementedGuarantee']['allPolicies'], fastSuccessPremises=[],
        premises=claims['implementedGuarantee']['cardinalityPremises'],
        literatureClaims=claims['claims'], nativeDomain=priors[2]['nativeDomain'],
        completeR103=True, completeA6e2=False, completeMathematics=False, completeGoal=False,
    )
    if mode == 'finish':
        write(RECEIPT, receipt)
    else:
        previous = read(RECEIPT)
        for key in ('recordedAtUtc', 'sourceCheckpointCommit'):
            receipt[key] = previous[key]
        assert previous == receipt
    print(json.dumps(dict(passed=True, verified=mode == 'verify', completeR103=True,
                         endpoints=len(names), modules=len(MODULES), prerequisites=len(prerequisites))))


if __name__ == '__main__':
    main()

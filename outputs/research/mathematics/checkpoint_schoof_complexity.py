"""R10.2 source/name checkpoint; no native challenge imports or execution."""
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
MODULES = ['CurveArithmeticSizeAsymptotics', 'SchoofOriginalComplexity', 'SchoofComplexityFamilies']
AUDIT = 'AuditSchoofComplexityCheckpoint'
PRIOR = 'docs/benchmarks/curve-arithmetic-model-source-checkpoint.json'
R9 = 'docs/benchmarks/curve-counter-parameters-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/schoof-complexity-source-checkpoint.json'
SEED = WORK + 'schoof-complexity-seed.json'
BASIS = WORK + 'classical-envelope-initial-memory-basis.json'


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
    prior, r9, basis = read(PRIOR), read(R9), read(BASIS)
    assert prior['passed'] and prior['completeR101'] and r9['passed'] and r9['completeR9']
    for item in (prior, r9):
        for key in ('sourceSha256', 'prerequisiteSourceSha256',
                    'reservedSourceSha256', 'toolchainConfigurationSha256'):
            verify(item[key])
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
        expected_cap = 2048 if module == MODULES[0] else basis['initialCapMiB']
        assert record['memoryCapMiB'] == expected_cap, module
        if module != MODULES[0]:
            closure, _ = dependency_order([module])
            assert set(basis['baselineClosure']) <= set(closure)
        for suffix in ('.json', '.log'):
            path = BASE + module + suffix
            checks[path] = digest(path)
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
    known = prior['sourceSha256'] | prior['prerequisiteSourceSha256']
    known |= r9['sourceSha256'] | r9['prerequisiteSourceSha256']
    prerequisites = {}
    for module in closure:
        if module in MODULES:
            continue
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
    failures = {}
    for path in sorted((ROOT / WORK).glob('schoof-complexity-*-development.*')):
        failures[path.relative_to(ROOT).as_posix()] = digest(path.relative_to(ROOT).as_posix())
    self_path = Path(__file__).resolve().relative_to(ROOT).as_posix()
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
                sourceCheckEvidenceSha256=checks, developmentEvidenceSha256=failures,
                checkpointScriptSha256={self_path: digest(self_path)},
                initialMemoryBasisSha256={BASIS: digest(BASIS)},
                priorReceiptSha256={PRIOR: digest(PRIOR), R9: digest(R9)},
                reservedSourceSha256=prior['reservedSourceSha256'],
                toolchainConfigurationSha256=prior['toolchainConfigurationSha256'])
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), modules=len(MODULES))))
        return
    assert read(SEED) == seed
    query = read(BASE + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == sources[audit_path]
    assert query['memoryCapMiB'] == basis['initialCapMiB']
    log = (ROOT / (BASE + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axiom_map = {}
    for name, raw in found:
        axioms = set(re.findall(r'[A-Za-z_][A-Za-z0-9_.]*', raw))
        assert axioms <= ALLOWED_AXIOMS, (name, axioms)
        axiom_map[name] = sorted(axioms)
    query_pins = {BASE + AUDIT + ext: digest(BASE + AUDIT + ext) for ext in ('.json', '.log')}
    trace = read(WORK + 'expression-bound-classical_public_price.json')
    receipt = dict(
        recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        toolchain='leanprover/lean4:v4.35.0-rc3',
        modules=MODULES, theorems=len(names), theoremNames=names,
        axiomDependencies=axiom_map, **seed, exactNameAxiomQuery=query, sourceCompilation=records,
        queryEvidenceSha256=query_pins, freshCombinedExactNameQuery=True,
        freshCombinedSourceBuild=False, prerequisiteSourceChecksReusedByExactHash=True,
        nativeEvidenceReusedFrom=R9, nativeCodeChanged=False, nativeCodeExecuted=False,
        sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        concreteCoefficient=trace['coefficient'], degree=trace['degree'],
        generalRadius='p.size + max(p.size, abs(a).size, abs(b).size) + 4 + rounds + cap + 1',
        generalBound='C*(R+1)^14; C*2^14*R^14 for R>=1',
        canonicalBound='C*(r+c+6)^14*(p.size+1)^14 when coefficient widths<=p.size, rounds<=r, cap<=c',
        asymptotic='Actual report work+retained is O(R^14); canonical with bounded settings is O(p.size^14)',
        correctness='The same actual report has the actual short-curve cardinality after actual admission',
        premises=['prime modulus', 'sampler word shape', 'actual admission for cardinality only',
                  'host=true implies p.size<=33550335', 'canonical coefficient widths and bounded settings for field-bit-only bound'],
        paperComparison='Schoof 1985 section 3 states O(log(q)^9) bit operations. The conservative implemented source-price bound is degree 14; no tight paper exponent is certified.',
        completeR102=True, completeA6e2=False, completeMathematics=False, completeGoal=False,
    )
    if mode == 'finish':
        write(RECEIPT, receipt)
    else:
        previous = read(RECEIPT)
        for key in ('recordedAtUtc', 'sourceCheckpointCommit'):
            receipt[key] = previous[key]
        assert previous == receipt
    print(json.dumps(dict(passed=True, verified=mode == 'verify', completeR102=True,
                         endpoints=len(names), modules=len(MODULES), prerequisites=len(prerequisites))))


if __name__ == '__main__':
    main()

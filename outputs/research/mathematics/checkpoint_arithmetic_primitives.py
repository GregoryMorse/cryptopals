"""Check a partial R10.1 source component; never accepts the whole arithmetic model."""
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

MODULES = [
    'CurveArithmeticPowerModel', 'CurveArithmeticScalarModel',
    'CurveArithmeticPolynomialModel', 'CurveArithmeticPowerPrimitives',
    'CurveArithmeticSubstitutionModel', 'CurveArithmeticSeriesModel',
    'CurveArithmeticGroupModel', 'CurveArithmeticReducerModel',
]
INVENTORY = 'CurveArithmeticPriceInventory'
AUDIT = 'AuditCurveArithmeticPrimitivesCheckpoint'
PRIOR = 'docs/benchmarks/curve-counter-parameters-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/curve-arithmetic-primitives-source-checkpoint.json'
WORK = 'outputs/research/mathematics/'
BASE = 'outputs/research/subgroup57/'
SEED = WORK + 'arithmetic-primitives-seed.json'
FRONTIER = WORK + 'arithmetic-primitive-frontier.json'


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def write(path, value):
    (ROOT / path).write_text(json.dumps(value, indent=2) + '\n', encoding='utf8')


def verify(pins):
    for path, expected in pins.items():
        assert digest(path) == expected, path


def main():
    mode = sys.argv[1]
    assert mode in ('prepare', 'finish', 'verify')
    prior = read(PRIOR)
    assert prior['passed'] and prior['completeR9'] and not prior['completeA6e2']
    for key in ('sourceSha256', 'prerequisiteSourceSha256',
                'reservedSourceSha256', 'toolchainConfigurationSha256'):
        verify(prior[key])
    names, sources, records, evidence, failures = [], {}, {}, {}, []
    for module in [*MODULES, INVENTORY]:
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', source, re.M)
        local_names = re.findall(r'^theorem (\w+)', source, re.M)
        assert bool(local_names) == (module != INVENTORY)
        names.extend('Cryptopals.' + module + '.' + name for name in local_names)
        sources[path] = digest(path)
        record = records[module] = read(BASE + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0, module
        assert record['sourceStableDuringCompilation']
        assert record['sourceSha256'] == sources[path], module
        for suffix in ('.json', '.log'):
            evidence[BASE + module + suffix] = digest(BASE + module + suffix)
        if record['memoryCapMiB'] > 2048:
            prefix = WORK + 'observation-' + module + '-' + sources[path][:12] + '-2048-attempt'
            failed = read(prefix + '.json')
            assert failed['exitCode'] and failed['sourceStableDuringCompilation']
            assert failed['memoryCapMiB'] == 2048 and failed['sourceSha256'] == sources[path]
            assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
            failures.append(failed)
            for suffix in ('.json', '.log'):
                evidence[prefix + suffix] = digest(prefix + suffix)
    assert len(names) == len(set(names)) == 88
    closure, _ = dependency_order([*MODULES, INVENTORY])
    assert 'SubgroupHost57' not in closure
    known = prior['sourceSha256'] | prior['prerequisiteSourceSha256']
    prerequisites = {}
    for module in closure:
        if module in [*MODULES, INVENTORY]:
            continue
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
    inventory = read(WORK + 'arithmetic-price-inventory.json')
    graph = {node['name']: node for node in inventory['definitions']}
    cuts = set()
    for module in MODULES:
        source = (ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8')
        cuts.update('Cryptopals.' + name for name in
                    re.findall(r':\s*\n\s*([A-Z]\w+(?:\.\w+)+)', source))

    def walk(start, stops):
        seen, todo = set(), list(start)
        while todo:
            name = todo.pop()
            if name in seen or name in stops or name not in graph:
                continue
            seen.add(name)
            todo.extend(graph[name]['directProjectCalls'])
        return seen

    reachable = walk(inventory['roots'], cuts)
    leaves = sorted(name for name in reachable if graph[name]['costDefinition'] and
                    not any(graph[child]['costDefinition'] for child in
                            walk(graph[name]['directProjectCalls'], set())))
    special = {
        'Cryptopals.SchoofBinaryPowerWork.Report.cost',
        'Cryptopals.SchoofBinaryPowerWork.Step.cost',
        'Cryptopals.SEAHeightProgram.Arithmetic.price',
        'Cryptopals.SEAProgramWork.price',
        'Cryptopals.SEASeriesReductionWork.budget',
        'Cryptopals.SchoofSchoolbookWork.charge',
    }
    batches = {'B': [], 'C': [], 'D': []}
    for name in leaves:
        short = name.removeprefix('Cryptopals.')
        batch = 'D' if name in special else ('B' if short.startswith('Schoof') or
            short.startswith(('CurveAuxiliary', 'ManualSquareRoot', 'PythonSquareRoot',
                'Euclidean', 'SEAController', 'SEACrt', 'SEAEntry', 'SEAGroup',
                'SEAIntegerSet', 'SEAMatch', 'SEAObservation', 'SEAPending',
                'SEAPoint', 'SEASingle', 'SEAUniform', 'SEAAdditional')) else 'C')
        batches[batch].append(name)
    assert sorted(sum(batches.values(), [])) == leaves
    frontier = dict(roots=inventory['roots'], definitions=len(graph),
        costLabelledDefinitions=sum(node['costDefinition'] for node in graph.values()),
        lexicalModelTargets=sorted(cuts), reachableAfterLexicalStops=len(reachable),
        candidateCostLeaves=leaves, candidateCount=len(leaves),
        candidateWorkBatches=batches,
        interpretation='Planning inventory only. Lexical stops and cost labels are not checked model coverage. Candidates include projections, operator dictionaries and already bounded aliases. R10.1 must classify every reachable primitive with a real producer/conversion theorem; neither this list nor its cardinality counts missing theorems.')
    if mode == 'prepare':
        write(FRONTIER, frontier)
        (ROOT / ('lean/' + AUDIT + '.lean')).write_text(
            '\n'.join('import ' + module for module in MODULES) + '\n\n' +
            '\n'.join('#print axioms ' + name for name in names) + '\n', encoding='utf8')
    else:
        assert read(FRONTIER) == frontier
    sources['lean/' + AUDIT + '.lean'] = digest('lean/' + AUDIT + '.lean')
    evidence[WORK + 'arithmetic-price-inventory.json'] = digest(WORK + 'arithmetic-price-inventory.json')
    evidence[FRONTIER] = digest(FRONTIER)
    evidence[WORK + 'checkpoint_arithmetic_primitives.py'] = digest(WORK + 'checkpoint_arithmetic_primitives.py')
    for path in sorted((ROOT / WORK).glob('arithmetic-model-*.json')):
        checked = read(path.relative_to(ROOT).as_posix())
        if checked['module'] not in [*MODULES, INVENTORY]:
            continue
        assert checked['sourceStableDuringCompilation'] and path.with_suffix('.log').is_file()
        for item in (path, path.with_suffix('.log')):
            evidence[item.relative_to(ROOT).as_posix()] = digest(item.relative_to(ROOT).as_posix())
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
        reservedSourceSha256=prior['reservedSourceSha256'],
        toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
        priorReceiptSha256={PRIOR: digest(PRIOR)}, sourceCheckEvidenceSha256=evidence)
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), candidateLeaves=len(leaves))))
        return
    assert read(SEED) == seed
    query = read(BASE + AUDIT + '.json')
    assert query['exitCode'] == 0 and query['sourceStableDuringCompilation']
    assert query['sourceSha256'] == sources['lean/' + AUDIT + '.lean']
    log = (ROOT / (BASE + AUDIT + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {name: sorted(item.strip() for item in body.split(',') if item.strip()) for name, body in found}
    assert all(set(items) <= ALLOWED_AXIOMS for items in axioms.values())
    query_pins = {BASE + AUDIT + suffix: digest(BASE + AUDIT + suffix) for suffix in ('.json', '.log')}
    if query['memoryCapMiB'] > 2048:
        prefix = WORK + 'observation-' + AUDIT + '-' + query['sourceSha256'][:12] + '-2048-attempt'
        failed = read(prefix + '.json')
        assert failed['exitCode'] and failed['sourceStableDuringCompilation']
        assert failed['sourceSha256'] == query['sourceSha256'] and failed['memoryCapMiB'] == 2048
        assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
        query_pins.update({prefix + suffix: digest(prefix + suffix) for suffix in ('.json', '.log')})
    caps = {}
    for module in MODULES:
        cap = str(records[module]['memoryCapMiB'])
        caps[cap] = caps.get(cap, 0) + sum(name.startswith('Cryptopals.' + module + '.') for name in names)
    core = dict(passed=True, pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
        modules=MODULES, definitionOnlyModules=[INVENTORY], theorems=len(names), theoremNames=names,
        **seed, sourceCompilation=records, sourceEndpointsByMemoryCapMiB=caps,
        sourceMemoryFailures=failures, exactNameAxiomQuery=query, queryEvidenceSha256=query_pins,
        axiomDependencies=axioms,
        finalRetainedSourceCompilerSeconds=round(sum(records[module]['seconds'] for module in MODULES), 3),
        activeDevelopmentSeconds=None, primitiveFrontier=FRONTIER,
        scope='Partial R10.1 only: uniform majorant algebra and scalar/polynomial/power/series/group/prepared-reducer conversions. The compiled definition inventory is a planning aid, not a coverage theorem. No native code changed or executed.',
        remainingObligations=['Classify/convert the elementary control-cost frontier and aliases.',
            'Discharge context, raw-power and concrete operator-dictionary producer laws.',
            'Declare the original-input size profile and prove complete primitive coverage.',
            'Finish R10.1 exact-name/model receipt, then R10.2-R11.5 in order.'],
        completeR101=False, completeA6e2=False, completeGoal=False,
        remainingExecutionRounds=14, nextExecutionRound='R10.1', registeredCombinedEndpoints=8691)
    if mode == 'finish':
        write(RECEIPT, dict(recordedAtUtc=datetime.now(UTC).isoformat(),
            sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(), **core))
    else:
        actual = read(RECEIPT)
        assert all(actual[key] == value for key, value in core.items())
        for key in ('sourceSha256', 'prerequisiteSourceSha256', 'sourceCheckEvidenceSha256',
                    'queryEvidenceSha256', 'reservedSourceSha256', 'toolchainConfigurationSha256'):
            verify(actual[key])
    print(json.dumps(dict(passed=True, verified=mode == 'verify', endpoints=len(names),
                         candidateLeaves=len(leaves), completeR101=False, caps=caps)))


if __name__ == '__main__':
    main()

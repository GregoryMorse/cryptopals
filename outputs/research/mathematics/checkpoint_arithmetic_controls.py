"""Exact-source/name checkpoint for R10.1 control batches B and C only."""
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

MODULES = ['CurveArithmeticClassicalControls', 'CurveArithmeticEntryControls',
    'CurveArithmeticControllerControls', 'CurveArithmeticGeneratorControls',
    'CurveArithmeticAtkinControls', 'CurveArithmeticElkiesControls',
    'CurveArithmeticProgramDependency', 'CurveArithmeticContextModel']
BRIDGE_NAMES = {
    'CurveArithmeticProgramDependency': [
        'height_instruction_price_congr', 'height_propagation_congr', 'height_budget_congr',
        'height_execute_irrelevant', 'classic_height_projection', 'classic_price_projection',
        'classic_budget_execute_independent', 'instruction_price_congr',
        'scalar_instruction_price', 'regular_scalar_instruction_price',
        'regular_jet_instruction_price', 'quotient_instruction_price',
        'program_budget_eq_sum', 'program_polynomial_bound'],
    'CurveArithmeticContextModel': [
        'schoolbook_charge_bound', 'series_reduction_budget', 'series_reduction_cost',
        'context_validation_budget', 'context_validation_cost', 'raw_power_budget',
        'raw_power_cost', 'raw_power_height', 'doubled_bit_width', 'nested_count_bit_width'],
}
AUDIT = 'AuditCurveArithmeticControlsCheckpoint'
PRIOR = 'docs/benchmarks/curve-arithmetic-primitives-source-checkpoint.json'
RECEIPT = 'docs/benchmarks/curve-arithmetic-controls-source-checkpoint.json'
WORK = 'outputs/research/mathematics/'
BASE = 'outputs/research/subgroup57/'
SEED = WORK + 'arithmetic-controls-seed.json'
SPECIAL = WORK + 'arithmetic-special-producer-map.json'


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
    for key in ('sourceSha256', 'prerequisiteSourceSha256', 'reservedSourceSha256',
                'toolchainConfigurationSha256'):
        verify(prior[key])
    expected_names, expected_targets, maps, map_pins = set(), set(), {}, {}
    frontier = read(WORK + 'arithmetic-primitive-frontier.json')
    for batch in ('b', 'c'):
        generator = WORK + 'generate_arithmetic_control_' + batch + '.py'
        subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / generator), 'verify'], check=True, cwd=ROOT)
        path = WORK + 'arithmetic-control-' + batch + '-model-map.json'
        mapping = maps[batch] = read(path)
        verify(mapping['sourceSha256'])
        if batch == 'c':
            verify(mapping['expandedDefinitionSourceSha256'])
        names = [row['theorem'] for row in mapping['mappings']]
        targets = [row['target'] for row in mapping['mappings']]
        assert len(names) == len(set(names)) and len(targets) == len(set(targets))
        assert targets == frontier['candidateWorkBatches'][batch.upper()]
        assert not expected_names.intersection(names) and not expected_targets.intersection(targets)
        expected_names.update(names)
        expected_targets.update(targets)
        for item in (path, generator):
            map_pins[item] = digest(item)
    assert len(expected_names) == len(expected_targets) == 137
    expected_names.update('Cryptopals.' + module + '.' + name
        for module, entries in BRIDGE_NAMES.items() for name in entries)
    assert len(expected_names) == 161
    names, sources, records, check_pins, failures = [], {}, {}, {}, []
    for module in MODULES:
        path = 'lean/' + module + '.lean'
        text = (ROOT / path).read_text(encoding='utf8')
        assert not re.search(r'\b(?:sorry|admit)\b|^\s*axiom\b', text, re.M)
        declared = re.findall(r'^theorem (\w+)', text, re.M)
        assert declared, module
        names.extend('Cryptopals.' + module + '.' + name for name in declared)
        sources[path] = digest(path)
        record = records[module] = read(BASE + module + '.json')
        assert record['exitCode'] == record['diagnosticLines'] == 0, module
        assert record['sourceStableDuringCompilation'] and record['sourceSha256'] == sources[path], module
        for suffix in ('.json', '.log'):
            check_pins[BASE + module + suffix] = digest(BASE + module + suffix)
        if record['memoryCapMiB'] > 2048:
            prefix = WORK + 'observation-' + module + '-' + sources[path][:12] + '-2048-attempt'
            failed = read(prefix + '.json')
            assert failed['exitCode'] and failed['sourceStableDuringCompilation']
            assert failed['sourceSha256'] == sources[path] and failed['memoryCapMiB'] == 2048
            assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
            failures.append(dict(record=failed, recordPath=prefix + '.json', logPath=prefix + '.log'))
            for suffix in ('.json', '.log'):
                check_pins[prefix + suffix] = digest(prefix + suffix)
    assert len(names) == len(set(names)) == 161 and set(names) == expected_names
    closure, _ = dependency_order(MODULES)
    assert 'SubgroupHost57' not in closure
    known = prior['sourceSha256'] | prior['prerequisiteSourceSha256']
    prerequisites = {}
    for module in closure:
        if module in MODULES:
            continue
        path = 'lean/' + module.replace('.', '/') + '.lean'
        assert path in known and digest(path) == known[path], path
        prerequisites[path] = known[path]
    for row in maps['b']['mappings']:
        assert digest(row['source']) == row['sourceSha256']
    for path in sorted((ROOT / WORK).glob('arithmetic-controls-*.json')):
        if not path.name.endswith(('-development.json', '-warning.json')):
            continue
        record = read(path.relative_to(ROOT).as_posix())
        assert record['module'] in [*MODULES, AUDIT] and record['sourceStableDuringCompilation']
        assert record['exitCode'] or record['diagnosticLines']
        for item in (path, path.with_suffix('.log')):
            check_pins[item.relative_to(ROOT).as_posix()] = digest(item.relative_to(ROOT).as_posix())
        if record['memoryCapMiB'] > 2048:
            prefix = WORK + 'observation-' + record['module'] + '-' + record['sourceSha256'][:12] + '-2048-attempt'
            failed = read(prefix + '.json')
            assert failed['exitCode'] and failed['sourceStableDuringCompilation']
            assert failed['sourceSha256'] == record['sourceSha256'] and failed['memoryCapMiB'] == 2048
            assert 'lean::memory_exception' in (ROOT / (prefix + '.log')).read_text(encoding='utf8')
            for suffix in ('.json', '.log'):
                check_pins[prefix + suffix] = digest(prefix + suffix)
    for path in sorted((ROOT / WORK).glob('arithmetic-e4-probe-*')):
        assert path.suffix in ('.json', '.log', '.lean'), path
        check_pins[path.relative_to(ROOT).as_posix()] = digest(path.relative_to(ROOT).as_posix())
    inventory_path = WORK + 'arithmetic-price-inventory.json'
    inventory = read(inventory_path)
    graph = {row['name']: row for row in inventory['definitions']}
    source = 'Cryptopals.SEAClassicRawWork.arithmetic'
    execution = 'Cryptopals.SEAClassicRawWork.execute'
    assert execution in graph[source]['directProjectCalls']
    reachable, pending = set(), list(inventory['roots'])
    while pending:
        current = pending.pop()
        if current in reachable or current not in graph:
            continue
        reachable.add(current)
        pending.extend(child for child in graph[current]['directProjectCalls']
                       if (current, child) != (source, execution))
    providers = sorted(row['name'] for row in graph.values() if any(
        name in row['directProjectCalls'] for name in [
            'Cryptopals.SEAHeightProgram.Arithmetic.mk', 'Cryptopals.SEAProgramWork.Prices.mk']))
    assert providers == sorted([
        source, 'Cryptopals.SEARegularScalarInstance.prices', 'Cryptopals.SEAScalarTargetWork.prices',
        'Cryptopals.SEARegularJetInstance.prices', 'Cryptopals.CurveQuotientTargetInputPrices.prices'])
    dependency = 'Cryptopals.CurveArithmeticProgramDependency.'
    context = 'Cryptopals.CurveArithmeticContextModel.'
    special_rows = {
        'Cryptopals.SEAHeightProgram.Arithmetic.price': dict(kind='concrete projection',
            theorems=[dependency + 'classic_height_projection', dependency + 'classic_price_projection',
                      dependency + 'classic_budget_execute_independent', dependency + 'height_budget_congr']),
        'Cryptopals.SEAProgramWork.price': dict(kind='concrete instruction dispatch/composition',
            theorems=[dependency + name for name in ['scalar_instruction_price',
                'regular_scalar_instruction_price', 'regular_jet_instruction_price',
                'quotient_instruction_price', 'program_budget_eq_sum', 'program_polynomial_bound']]),
        'Cryptopals.SEASeriesReductionWork.budget': dict(kind='context primitive',
            theorems=[context + 'series_reduction_budget', context + 'series_reduction_cost']),
        'Cryptopals.SchoofSchoolbookWork.charge': dict(kind='bounded source alias',
            theorems=[context + 'schoolbook_charge_bound']),
    }
    for target in ['Cryptopals.SchoofBinaryPowerWork.Report.cost', 'Cryptopals.SchoofBinaryPowerWork.Step.cost']:
        assert target not in reachable
        special_rows[target] = dict(kind='getter below irrelevant execution field',
            theorems=[dependency + 'height_execute_irrelevant', dependency + 'classic_budget_execute_independent'],
            reachableAfterCheckedFieldCut=False,
            actualExecutionBoundary='Static-price dependency only. The existing R9 execution-to-budget laws and CurveArithmeticPowerPrimitives.scalar_actual_cost still price actual executed binary powers; no arbitrary report or multiplier fee is assumed small.')
    assert set(special_rows) == set(frontier['candidateWorkBatches']['D'])
    assert all(name in expected_names for row in special_rows.values() for name in row['theorems'])
    special = dict(candidateDispositions=special_rows, concreteDictionaryProviders=providers,
        ignoredRecordFieldEdge=[source, execution],
        sourceFieldDependencyTheorem=dependency + 'classic_budget_execute_independent',
        overapproximateReachableDefinitionsAfterCut=len(reachable),
        sourceInventorySha256=digest(inventory_path),
        relatedProducerTheorems=[context + name for name in ['context_validation_budget',
            'context_validation_cost', 'raw_power_budget', 'raw_power_cost', 'raw_power_height',
            'doubled_bit_width', 'nested_count_bit_width']],
        scope='All six special frontier candidates have checked primitive/projection/dispatch dispositions. Graph traversal corroborates the kernel-checked static-budget field-invariance theorem; traversal alone is not semantic proof. This does not establish every original-input producer or whole-price asymptotic: R10.1 E-F and R10.2-R10.3 remain open.')
    if mode == 'prepare':
        write(SPECIAL, special)
    else:
        assert read(SPECIAL) == special
    map_pins[SPECIAL] = digest(SPECIAL)
    map_pins[inventory_path] = digest(inventory_path)
    check_pins[WORK + 'checkpoint_arithmetic_controls.py'] = digest(WORK + 'checkpoint_arithmetic_controls.py')
    map_pins[WORK + 'arithmetic-primitive-frontier.json'] = digest(WORK + 'arithmetic-primitive-frontier.json')
    if mode == 'prepare':
        (ROOT / ('lean/' + AUDIT + '.lean')).write_text(
            '\n'.join('import ' + module for module in MODULES) + '\n\n' +
            '\n'.join('#print axioms ' + name for name in names) + '\n', encoding='utf8')
    sources['lean/' + AUDIT + '.lean'] = digest('lean/' + AUDIT + '.lean')
    artifacts = {}
    for module in MODULES:
        path = 'lean/.lake/build/lib/lean/' + module + '.olean'
        for item in (path, path + '.private', path + '.server'):
            if (ROOT / item).is_file():
                artifacts[item] = digest(item)
    seed = dict(sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
        priorReceiptSha256={PRIOR: digest(PRIOR)}, reservedSourceSha256=prior['reservedSourceSha256'],
        toolchainConfigurationSha256=prior['toolchainConfigurationSha256'],
        sourceCheckEvidenceSha256=check_pins, modelMapEvidenceSha256=map_pins,
        queryRootArtifactSha256=artifacts)
    if mode == 'prepare':
        write(SEED, seed)
        print(json.dumps(dict(prepared=True, endpoints=len(names), batches={'B': 64, 'C': 73}, producerBridges=24)))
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
        for suffix in ('.json', '.log'):
            query_pins[prefix + suffix] = digest(prefix + suffix)
    caps = {}
    for module in MODULES:
        cap = str(records[module]['memoryCapMiB'])
        caps[cap] = caps.get(cap, 0) + sum(name.startswith('Cryptopals.' + module + '.') for name in names)
    core = dict(passed=True, pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
        modules=MODULES, theorems=len(names), theoremNames=names, **seed,
        sourceCompilation=records, sourceMemoryFailures=failures,
        sourceEndpointsByMemoryCapMiB=caps, exactNameAxiomQuery=query,
        queryEvidenceSha256=query_pins, axiomDependencies=axioms,
        sourceTargetMap={batch.upper(): maps[batch]['mappings'] for batch in ('b', 'c')},
        finalRetainedSourceCompilerSeconds=round(sum(item['seconds'] for item in records.values()), 3),
        activeDevelopmentSeconds=None, completeBatchB=True, completeBatchC=True,
        completeSpecialCandidateDispositions=True, producerBridgeEndpoints=24,
        specialProducerMap=SPECIAL,
        completeR101=False, completeA6e2=False, completeGoal=False,
        remainingExecutionRounds=14, nextExecutionRound='R10.1', registeredCombinedEndpoints=8691,
        scope='All 64 batch-B and 73 batch-C fixed frontier targets have literal source-specific polynomial conversion theorems, with 24 additional static-dependency/context/raw-power/width bridge endpoints. Each is kernel checked and audited by exact name. All six special candidates have primitive/projection/dispatch dispositions. No generated source/manifest is trusted without compiler/name checks. Full original-input primitive coverage, R10.1 acceptance and end-to-end asymptotics remain open; explicit operand premises still need their original-input producers.')
    if mode == 'finish':
        write(RECEIPT, dict(recordedAtUtc=datetime.now(UTC).isoformat(),
            sourceCheckpointCommit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(), **core))
    else:
        actual = read(RECEIPT)
        assert all(actual[key] == value for key, value in core.items())
        for key in ('sourceSha256', 'prerequisiteSourceSha256', 'sourceCheckEvidenceSha256',
                    'modelMapEvidenceSha256', 'queryEvidenceSha256', 'reservedSourceSha256',
                    'toolchainConfigurationSha256'):
            verify(actual[key])
    print(json.dumps(dict(passed=True, verified=mode == 'verify', endpoints=len(names),
                         completeBatchB=True, completeBatchC=True, completeR101=False, caps=caps)))


if __name__ == '__main__':
    main()

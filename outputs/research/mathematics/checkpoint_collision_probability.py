"""Retain complete generated-solver wrong-or-none bounds under explicit fresh-coordinate laws; primary-paper acceptance remains open."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
CHECKS = BASE + 'paper-p1-p15-source/'
TARGET = 'docs/benchmarks/collision-probability-source-checkpoint.json'
PARENTS = ['docs/benchmarks/collision-request-source-checkpoint.json',
           'docs/benchmarks/collision-probability-budget-source-checkpoint.json']
MODULES = ['CollisionReliabilityPublic']
AUDIT = 'AuditCollisionProbabilityPublic'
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


mode = sys.argv[1]
assert mode in ('finish', 'verify')
assert read(BASE + 'controller-wip.json')['liveOwnedProcess'] is None
parents = [read(path) for path in PARENTS]
known = {}
for parent in parents:
    assert parent['passed'] and not parent['completeGoal']
    for field in ['sourceSha256', 'prerequisiteSourceSha256', 'reservedSourceSha256',
                  'toolchainConfigurationSha256', 'sourceCheckEvidenceSha256']:
        verify(parent[field])
    known.update(parent['sourceSha256'] | parent['prerequisiteSourceSha256'] | parent.get('fullWorkSourceSha256', {}))
verify(known)
names, sources = [], {}
for module in MODULES:
    path = 'lean/' + module + '.lean'
    source = (ROOT / path).read_text(encoding='utf8')
    assert not re.search(r'^\s*(?:axiom|opaque)\b|\bsorry\b|\badmit\b', source, re.M)
    namespace, = re.findall(r'^namespace (\S+)', source, re.M)
    names.extend(namespace + '.' + name for name in re.findall(r'^theorem (\w+)', source, re.M))
    sources[path] = digest(path)
assert len(names) == len(set(names)) == 32
audit_path = 'lean/' + AUDIT + '.lean'
assert (ROOT / audit_path).read_text(encoding='utf8') == (
    ''.join('import ' + module + '\n' for module in MODULES) + '\n' +
    ''.join('#print axioms ' + name + '\n' for name in names))
sources[audit_path] = digest(audit_path)
order, graph = dependency_order([AUDIT])
assert 'SubgroupHost57' not in order
prerequisites = {}
for module in order:
    if module in [*MODULES, AUDIT]:
        continue
    path = 'lean/' + module + '.lean'
    assert path in known and digest(path) == known[path], path
    prerequisites[path] = known[path]
records, memories, evidence = {}, {}, {}
for module in [*MODULES, AUDIT]:
    record = records[module] = read(CHECKS + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == sources['lean/' + module + '.lean']
    assert record['memoryCapMiB'] == 2048
    verify({'lean/' + key + '.lean': value for key, value in record['projectDependencySha256'].items()})
    if module != AUDIT:
        assert record['diagnosticLines'] == 0
        assert not (ROOT / (CHECKS + module + '.log')).read_text(encoding='utf8').strip()
    memory_path = CHECKS + module + '-windows-memory-3072.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == 3072
    assert memory['peakJobMemoryMiB'] < 3072 + 4
    for path in [CHECKS + module + '.json', CHECKS + module + '.log', memory_path]:
        evidence[path] = digest(path)
log = (ROOT / (CHECKS + AUDIT + '.log')).read_text(encoding='utf8')
matches = list(DEPENDENCIES.finditer(log))
assert [match.group(1) for match in matches] == names
assert not DEPENDENCIES.sub('', log).strip()
axioms = {}
for match in matches:
    used = {part.strip() for part in (match.group(2) or '').split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[match.group(1)] = sorted(used)
baseline = parents[1]['largerCapJustification']['sourceExactLowerCapFailure']
baseline_pins = parents[1]['developmentEvidenceSha256']
verify(baseline_pins)
assert read(baseline)['exitCode'] != 0
assert read(baseline)['sourceSha256'] == known['lean/CollisionProbabilityBudget.lean']
for module in [*MODULES, AUDIT]:
    closure, _ = dependency_order([module])
    assert 'CollisionProbabilityBudget' in closure
if mode == 'finish':
    folder = ROOT / BASE / 'collision-request-development'
    development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
                   for path in sorted(folder.iterdir()) if path.is_file()}
else:
    development = read(TARGET)['developmentEvidenceSha256']
verify(development)
helpers = [BASE + 'checkpoint_collision_probability.py', BASE + 'run_collision_request_source.py',
           BASE + 'run_collision_request_with_os_cap.py', 'docs/COLLISION_PROBABILITY_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, componentOnly=True,
    pureMathematicsOnly=True, toolchain=parents[0]['toolchain'], modules=MODULES, theorems=32,
    theoremNames=names, sourceSha256=sources, prerequisiteSourceSha256=prerequisites,
    projectImportGraph=graph, sourceCompilation=records, windowsMemoryEvidence=memories,
    sourceCheckEvidenceSha256=evidence, axiomDependencies=axioms,
    sourceCompilerSeconds=round(sum(records[module]['seconds'] for module in MODULES), 3),
    exactNameQuerySeconds=records[AUDIT]['seconds'], developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in helpers},
    parentReceiptSha256={path: digest(path) for path in PARENTS},
    reservedSourceSha256=parents[0]['reservedSourceSha256'],
    toolchainConfigurationSha256=parents[0]['toolchainConfigurationSha256'],
    initialCapBaselineReuse=dict(baselineModule='CollisionProbabilityBudget', failure=baseline,
        sourceSha256=known['lean/CollisionProbabilityBudget.lean'], evidenceSha256=baseline_pins,
        containedInEveryNewClosure=True, exactTarget2048AttemptClaimed=False),
    actualBridgeContextAndObservedOutputsProved=True, actualBridge138BitEventBoundProved=True,
    bridgeTargetPositivityAndComputedCandidateBudgetProved=True,
    herdingActualRunAndFullNoResultCorrespondenceProved=True,
    herdingReturnedPrefixLengthCommitmentAndPaddedDigestProved=True,
    herdingFlattenedBytePrefixAndLengthProved=True,
    expandableActualRunAndFullNoResultCorrespondenceProved=True,
    expandableActualOriginalDistinctBytesLengthAndPaddedDigestProved=True,
    actualWrongOrNoneEventsBounded=True, conditionalWhole128BitIntegerAndRationalBoundsProved=True,
    freshCoordinateLawIsExplicitPremise=True, numericTailAssumedAsModelPremise=False,
    independentRequestEventsAssumed=False, concreteAesSamplingLawProved=False,
    actualGeneratedSolverProcessRefinementProved=True, wholeConstructionProbabilityConnected=True,
    completeR104b3E4=True, completeR104b3StepE=True, completeR104b3StepF=False,
    fullP16P18ConstructionAcceptance=False, completeR104b3=False, completeR104b=False,
    completeA6e2=False, completeMathematics=False, completeGoal=False,
    freshCombinedSourceBuild=False, nativeCodeChanged=False, nativeCodeExecuted=False,
    nextExecutionTask='R10.4b.3', nextProofStep='F: primary P16-P18 required variants, supported costs, errata and native handoff',
    remaining=['F: primary-paper versions/sections and exact required algorithm-variant coverage',
        'F: supported implemented costs versus paper variant costs; no unsupported optimized claim',
        'F: confirmed versus suspected errata with primary evidence and consolidated native handoff',
        'Concrete compression-output laws and native retry/admission changes remain explicit separate boundaries'])
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', newTheorems=32,
    sourceCompilerSeconds=receipt['sourceCompilerSeconds'], querySeconds=receipt['exactNameQuerySeconds'],
    completeStepE=True, wholeConstructionProbabilityConnected=True, completeR104b3=False, completeGoal=False)))

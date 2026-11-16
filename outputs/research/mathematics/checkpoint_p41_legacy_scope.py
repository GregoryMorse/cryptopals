"""Accept exact existing P41 mathematics; never execute native challenge code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'p41-legacy-source/'
TARGET = 'docs/benchmarks/p41-legacy-math-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()
def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ['finish', 'verify']
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE + 'p41-legacy-audit-plan.json')
assert len(plan['modules']) == 20
assert plan['freshSourceModules'] == ['Fault66ConcreteMaskedCompletion',
    'Fault66HazardTree', 'Fault66FullBudget', 'P256HistoricalCall870']
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 233
verify(plan['sourceSha256'])
known = {}
for path in plan['baselineReceipts']:
    receipt = read(path)
    assert receipt['passed']
    known.update(receipt['sourceSha256'])
new_sources = {'lean/' + m + '.lean' for m in
    plan['freshSourceModules'] + [plan['auditModule']]}
records, memories, sources, pins = {}, {}, {}, {}
for module in plan['freshSourceModules'] + [plan['auditModule']]:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    assert digest('lean/' + module + '.lean') == record['sourceSha256'] == digest(WORK + module + '.lean.txt')
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
    for path, expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected
        sources[path] = expected
        if path not in new_sources:
            assert known[path] == expected, path
    cap = plan['windowsMemoryCapsMiB'][module]
    memory = memories[module] = read(WORK + module + '-windows-memory-' + str(cap) + '.json')
    assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == 2048
    assert memory['windowsJobMemoryCapMiB'] == cap and memory['peakJobMemoryMiB'] <= cap + 4
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-' + str(cap) + '.json']:
        pins[WORK + module + suffix] = digest(WORK + module + suffix)
query = (ROOT / (WORK + plan['auditModule'] + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(query)
assert [name for name, _ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('', query).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    if path != 'lean/' + plan['auditModule'] + '.lean':
        assert not re.search(r'\b(?:sorry|admit|axiom)\b', without_comments((ROOT / path).read_text(encoding='utf8')))
assert len(sources) == 31
retained = [BASE + 'p41-legacy-audit-plan.json', BASE + 'run_p41_legacy_source.py',
    BASE + 'run_p41_legacy_with_os_cap.py', BASE + 'checkpoint_p41_legacy_scope.py',
    'docs/P41_LEGACY_MATH_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
    theoremNames=plan['theoremNames'], checkedExactNames=233,
    sourceModules=plan['modules'], freshlyCompiledSourceModules=plan['freshSourceModules'],
    sourceSha256=sources, axiomDependencies=axioms,
    sourceChecks=records, windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=pins,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    baselineReceiptSha256={path: digest(path) for path in plan['baselineReceipts']},
    finalSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in plan['freshSourceModules']), 3),
    finalExactNameQueryCompilerSeconds=records[plan['auditModule']]['compilerSeconds'],
    binaryObservationSoundnessOnStatedDomainChecked=True,
    partialAndEmptyPrefixCompletion32Checked=True,
    manualMaskedAndSplitFallbackChecked=True,
    signedRecodingChecked=True, signedAdaptiveRecoveryChecked=False,
    fullHistoricalObservationBridgeChecked=False,
    conditionalAdaptiveHazardCountingChecked=True,
    actualCoordinateOrHistoricalPopulationLawProved=False,
    historicalWholeRecoveryFailureBoundProved=False,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    completeP41LegacyComponent=True, completeP41=False, completeR104d2=False,
    completeMathematics=False, completeGoal=False, freshCombinedSourceBuild=False,
    publishedCombinedBaseline=8691, nextTask='R10.4d.2/P3/P41-R1')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=233,
    sourceClosure=len(sources), completeP41=False, completeGoal=False)))

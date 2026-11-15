"""Check the general digit-lifting component without running challenge code."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'group-prime-power-source/'
TARGET = 'docs/benchmarks/group-prime-power-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE + 'group-prime-power-audit-plan.json')
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 21
verify(plan['sourceSha256'])
verify(plan['baselineReceiptSha256'])
verify(plan['selectedPrerequisiteSourceSha256'])
assert not set(plan['sourceSha256']).intersection(state['protectedSourceSha256'])
baseline, = [read(path) for path in plan['baselineReceiptSha256']]
assert baseline['passed']
for path, expected in plan['selectedPrerequisiteSourceSha256'].items():
    assert baseline['sourceSha256'][path] == expected, path

records, memories, evidence = {}, {}, {}
caps = dict(GroupPrimePowerDigits=3072, GroupPrimePowerLifting=4096,
    GroupPrimePowerReconstruction=4096, AuditGroupPrimePowerScope=4096)
for module in [*plan['modules'], plan['auditModule']]:
    record_path = WORK + module + '.json'
    record = records[module] = read(record_path)
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == plan['sourceSha256']['lean/' + module + '.lean']
    assert record['memoryCapMiB'] == 2048 and record['explicitImportClosure']
    assert record['freshDependencyBuild'] is False
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        assert not (ROOT / (WORK + module + '.log')).read_text(encoding='utf8').strip()
        source = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
        assert not re.search(r'\b(?:sorry|admit|axiom)\b', source)
    needed = set()
    def include(name):
        for dependency in plan['graph'][name]:
            if dependency not in needed:
                needed.add(dependency)
                include(dependency)
    include(module)
    assert {Path(path).name.split('.')[0]
        for path in record['importedArtifactSha256']} == needed
    for dependency in needed:
        path = 'lean/' + dependency + '.lean'
        assert record['projectDependencySha256'][path] == plan['sourceSha256'][path]
    cap = caps[module]
    memory_path = WORK + module + '-windows-memory-' + str(cap) + '.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap + 4
    for path in [record_path, WORK + module + '.log', memory_path]:
        evidence[path] = digest(path)

log = (ROOT / (WORK + plan['auditModule'] + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)

routes = read('docs/benchmarks/group-prime-power-routes.json')
assert routes['passed'] and routes['pureArithmeticOnly']
assert routes['caseCount'] == 6280
assert routes['pythonReconstructions'] == routes['csharp']['cases'] == 12560
assert routes['pythonLocalResidues'] == routes['csharp']['localCases'] == 24912
assert routes['csharp']['invalid'] == 16 and routes['csharp']['wideLastProbeRejections'] == 2
assert routes['manualPythonNativeHelpersDenied']
assert not routes['globalChallengeProjectBuilt'] and not routes['protectedSourceCompiled']
assert routes['temporaryHarnessAndInputsRemoved']
verify(routes['sourceSha256'])

development = {path.relative_to(ROOT).as_posix(): digest(path.relative_to(ROOT).as_posix())
    for path in sorted((ROOT / (BASE + 'group-prime-power-development')).iterdir())
    if path.is_file() and not path.name.endswith('.setup.json')}
for path in development:
    if not path.endswith('.json') or 'windows-memory' in path:
        continue
    record = read(path)
    assert digest(path[:-5] + '.lean.txt') == record['sourceSha256']
removed = read(BASE + 'group-prime-power-removed-map-hashes.json')
assert removed['removed'] and len(removed['sha256']) == 3
assert all(not (ROOT / path).exists() for path in removed['sha256'])
retry = {}
for module, cap in [('GroupPrimePowerDigits', 2048), ('GroupPrimePowerLifting', 3072)]:
    path = WORK + module + '-windows-memory-' + str(cap) + '.json'
    retry[path] = read(path)
    assert retry[path]['exitCode'] != 0
    assert retry[path]['peakJobMemoryMiB'] >= cap - 1
    evidence[path] = digest(path)
retained = [BASE + path for path in [
    'group-prime-power-audit-plan.json', 'group-prime-power-draft-provenance.json',
    'group-prime-power-removed-map-hashes.json', 'run_group_prime_power_source.py',
    'run_group_prime_power_with_os_cap.py', 'checkpoint_group_prime_power.py']]
retained += ['docs/GROUP_PRIME_POWER_WORK.md', 'docs/benchmarks/group-prime-power-routes.json']
paper_text = (ROOT / 'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
paper26, = re.findall(r'^### P26 [^\n]*\n.*?(?=^### |^## |\Z)', paper_text, re.M | re.S)
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, repairId='P26-prime-power-lifting',
    completeDigitInvariant=True, completeLiftingLoop=True, completeCRTReconstruction=True,
    matchingArithmeticRoutesChecked=True, checkedExactNames=21, theoremNames=plan['theoremNames'],
    axiomDependencies=axioms, freshLiteralNameQuery=True, freshCombinedSourceBuild=False,
    sourceModules=plan['modules'], sourceSha256=plan['sourceSha256'], importGraph=plan['graph'],
    selectedPrerequisiteSourceSha256=plan['selectedPrerequisiteSourceSha256'],
    baselineReceiptSha256=plan['baselineReceiptSha256'],
    sourceCheckEvidenceSha256=evidence, sourceChecks=records, windowsMemoryChecks=memories,
    lowerCapFailureEvidence=retry, developmentEvidenceSha256=development,
    removedRedundantArtifactMaps=removed, retainedEvidenceSha256={path:digest(path) for path in retained},
    paper26ScopeSha256=sha256(paper26.encode()).hexdigest(),
    algorithmInput='base, target, positive exact period, radix/exponent factors; no secret exponent input',
    completenessDomain='Commutative group, base has exact positive order N, each radix >= 2 and radix^e divides N, factor LCM=N, target=g^x and 0<=x<N.',
    acceptedResultSoundnessDomain='All inputs for which the guarded result returns some candidate.',
    failure='Deterministic empty wrong-or-no-result event on the completeness domain; not an unconditional claim about arbitrary invalid inputs.',
    costUnit='BSGS baby-table insertions and giant probes only; exponentiation/inversion/CRT and physical time are separate.',
    completeBSGSWork='sum(e * 2 * ceilingWidth(radix))',
    allInputAttemptWork='sum(e * (2 * ceilingWidth(radix) + 1))',
    exceptionalCases=['exponent zero', 'period one', 'empty factors for period one',
        'overlapping factors with full LCM coverage', 'composite radices', 'invalid guards'],
    nativeProtocolCodeChanged=False, globalChallengeProjectBuilt=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    toolchainConfigurationSha256={path:digest(path) for path in
        ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeD1=True, completeD2=True, completeD3=True, completeD4=False,
    completeR104c1=False, completeMathematics=False, completeGoal=False,
    nextExecutionTask='R10.4c.1/C1.D4')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, ensure_ascii=False, indent=2)+'\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode=='verify', exactNames=21,
    completeD1=True, completeD2=True, completeD3=True, completeR104c1=False, completeGoal=False)))

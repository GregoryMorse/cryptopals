"""Join exact Set 4 sources, split name audits and the full timing probability law."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'challenge-set4-source/'
TARGET = 'docs/benchmarks/challenge-set4-entry-math-proofs.json'
PRIOR = 'docs/benchmarks/challenge-set3-entry-math-proofs.json'
PAPERS = 'docs/benchmarks/paper-scope-p1-p15.json'
D25 = 'docs/benchmarks/challenge-set4-d25-entry-math-proofs.json'
D29 = 'docs/benchmarks/challenge-set4-d29-entry-math-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, THEOREM, NAMESPACE, without_comments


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
prior, papers = read(PRIOR), read(PAPERS)
assert prior['passed'] and prior['completeS3R1'] and papers['passed']
for helper in ['checkpoint_challenge_set4_d25.py', 'checkpoint_challenge_set4_d29.py']:
    result = subprocess.run([sys.executable, '-X', 'utf8', str(ROOT / (BASE + helper)), 'verify'],
                            cwd=ROOT, capture_output=True, text=True, encoding='utf8')
    assert result.returncode == 0, result.stdout + result.stderr
modules = ['TimingEntry', 'TimingProbabilityEntry', 'Set4ChallengeLedger',
           'AuditSet4ChallengeLedger', 'AuditSet4ProbabilityLedger']
all_fresh = ['Solution4_25', 'Solution4_26', 'Solution4_27', 'StreamEditEntry', 'IVKeyEntry',
             'AuditSet4EntryD25', 'LengthExtensionEntry', 'AuditSet4EntryD29'] + modules
caps = {m: 2048 for m in all_fresh}
caps.update(TimingEntry=3072, Set4ChallengeLedger=3072, AuditSet4ChallengeLedger=3072,
            TimingProbabilityEntry=4096, AuditSet4ProbabilityLedger=4096)
sources = dict(prior['sourceSha256'])
records, memories, evidence = {}, {}, {}
for module in all_fresh:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    assert record['sourceSha256'] == digest('lean/' + module + '.lean') == digest(WORK + module + '.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines'] == 0
    for path, expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected, path
        sources[path] = expected
    memory = memories[module] = read(WORK + module + '-windows-memory-' + str(caps[module]) + '.json')
    assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == 2048
    assert memory['windowsJobMemoryCapMiB'] == caps[module] and memory['peakJobMemoryMiB'] <= caps[module] + 4
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-' + str(caps[module]) + '.json']:
        evidence[WORK + module + suffix] = digest(WORK + module + suffix)
    for imported, expected in record['importGraph'].items():
        code = without_comments((ROOT / ('lean/' + imported.replace('.', '/') + '.lean')).read_text(encoding='utf8'))
        assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == expected

legacy = ['MerkleDamgard'] + [f'Solution4_{i}' for i in range(28, 33)] + ['Timing32SourceHost', 'Timing32SourceWideBudget']
reused, legacy_evidence, without_job_record = {}, {}, []
for module in legacy:
    record = reused[module] = read(BASE + 'paper-p1-p15-source/' + module + '.json')
    source = 'lean/' + module + '.lean'
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['diagnosticLines'] == 0
    assert record['memoryCapMiB'] == 2048
    assert digest(source) == record['sourceSha256'] == papers['sourceSha256'][source] == sources[source]
    for suffix in ['.json', '.log']:
        path = BASE + 'paper-p1-p15-source/' + module + suffix
        legacy_evidence[path] = digest(path)
    memory = BASE + 'paper-p1-p15-source/' + module + '-windows-memory-2048.json'
    if (ROOT / memory).is_file(): legacy_evidence[memory] = digest(memory)
    else: without_job_record.append(module)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', without_comments((ROOT / path).read_text(encoding='utf8'))), path

names, axioms, queries = [], {}, {}
for module, count in [('AuditSet4ChallengeLedger', 141), ('AuditSet4ProbabilityLedger', 18)]:
    selected = PRINT.findall((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
    assert len(selected) == len(set(selected)) == count
    log = (ROOT / (WORK + module + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == selected and not DEPENDENCIES.sub('', log).strip()
    for name, raw in found:
        used = {part.strip() for part in raw.split(',') if part.strip()}
        assert used <= ALLOWED_AXIOMS and name not in axioms, (name, used)
        axioms[name] = sorted(used)
    names.extend(selected)
    queries[module] = dict(exactNames=count, source='lean/' + module + '.lean', log=WORK + module + '.log')
assert len(names) == len(set(names)) == 159
new_modules = ['StreamEditEntry', 'IVKeyEntry', 'LengthExtensionEntry', 'TimingEntry',
               'TimingProbabilityEntry', 'Set4ChallengeLedger']
selected_modules = [f'Solution4_{i}' for i in range(25, 33)] + ['MerkleDamgard', 'Timing32SourceHost', 'Timing32SourceWideBudget'] + new_modules
scanned, new_names = [], []
for module in selected_modules:
    code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
    namespace, = NAMESPACE.findall(code)
    local = [namespace + '.' + name for name in THEOREM.findall(code)]
    scanned.extend(local)
    if module in new_modules: new_names.extend(local)
assert set(scanned) == set(names) and len(new_names) == 65
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
               for p in sorted((ROOT / (BASE + 'challenge-set4-development')).iterdir()) if p.is_file()}
lower = {}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        old = read(path)
        assert digest(path[:-5] + '.lean.txt') == old['sourceSha256']
        log = (ROOT / path).with_suffix('.log').read_text(encoding='utf8')
        if old['exitCode'] and old['module'] in ['TimingEntry', 'TimingProbabilityEntry'] and \
                ('bad_alloc' in log or 'failed to read file' in log):
            assert old['importedArtifactSha256'] == records[old['module']]['importedArtifactSha256']
            lower.setdefault(old['module'], []).append(path)
assert set(lower) == {'TimingEntry', 'TimingProbabilityEntry'}
retained = [BASE + 'checkpoint_challenge_set4_entry.py', BASE + 'run_challenge_set4_d31_source.py',
            BASE + 'run_challenge_set4_d31_with_os_cap.py', 'docs/CHALLENGE_SET4_ENTRY_ACCEPTANCE.md']
prior_names = set()
for path in ['docs/benchmarks/challenge-ecb-entry-math-proofs.json',
             'docs/benchmarks/challenge-set2-entry-math-proofs.json', PRIOR]:
    prior_names.update(read(path)['theoremNames'])
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names),
    newProofNames=new_names, newProofDeclarations=len(new_names),
    checkedReceiptUnionNames=len(prior_names | set(names)), sourceSha256=sources,
    sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
    reusedExactSourceChecks=reused, reusedSourceCheckEvidenceSha256=legacy_evidence,
    reusedModulesWithoutStandaloneWindowsRecord=without_job_record,
    developmentEvidenceSha256=development, lowerCapIdenticalImportEvidence=lower,
    exactNameQueries=queries, axiomDependencies=axioms,
    retainedEvidenceSha256={p: digest(p) for p in retained},
    priorReceiptSha256={p: digest(p) for p in [PRIOR, PAPERS, D25, D29]},
    completeS4R1=True, completeD25=True, completeD29=True, completeD31=True,
    callbackOnlyClientsWithPublicLengths=True, scoreRowsCachedBeforeRanking=True,
    sevenDeterministicWholeBadEventsEmpty=True, exactNoisyWholeEventTransport=True,
    engineeringTimingSamples=1025, engineeringTimingAttempts=1, timingTagBytes=20,
    engineeringTimingQueryCap=10496001, idealTimingQueryCap=5121,
    fullRejectionWrongOrAbsentUnionAtMostTwoPowMinus128=True,
    measurableIndependentUniformFiniteSourceWordLawRequired=True,
    physicalNetworkOrSeededFixtureIIDLawClaimed=False, expensiveFixedFixtureRechecked=False,
    legacyTimingQueryCap=2662402, legacyTimingSampleBudgetSilentlyStrengthened=False,
    nativeEngineeringProfileExecutionOpen=True, nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'], freshCombinedSourceBuild=False,
    publishedCombinedBaseline=8691, completeR104e2=False, completeMathematics=False, completeGoal=False,
    nextTask='R10.4e.2/D1/33')
if mode == 'finish': (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names), newDeclarations=len(new_names),
                      receiptUnionNames=receipt['checkedReceiptUnionNames'], sourceUnion=len(sources), completeS4R1=True)))

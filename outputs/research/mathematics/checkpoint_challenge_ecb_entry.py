"""Accept S1-R2 and the first-eight empty events over the accepted S1-R1 source."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'challenge-ecb-source/'
TARGET = 'docs/benchmarks/challenge-ecb-entry-math-proofs.json'
COMPONENT = 'docs/benchmarks/challenge-set1-entry-math-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, without_comments


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ['finish', 'verify']
state = read(BASE + 'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
old_check = subprocess.run([sys.executable, '-X', 'utf8',
    str(ROOT / (BASE + 'checkpoint_set1_entry_math.py')), 'verify'],
    cwd=ROOT, capture_output=True, text=True, encoding='utf8')
assert old_check.returncode == 0, old_check.stdout + old_check.stderr
component = read(COMPONENT)
assert component['passed'] and component['completeS1R1']
modules = ['EcbLineRanking', 'Set1ChallengeLedger', 'AuditSet1ChallengeLedger']
sources = dict(component['sourceSha256'])
evidence, records, memories = {}, {}, {}
for module in modules:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    assert digest('lean/' + module + '.lean') == record['sourceSha256']
    assert digest(WORK + module + '.lean.txt') == record['sourceSha256']
    assert module.startswith('Audit') or record['diagnosticLines'] == 0
    for path, expected in record['projectDependencySha256'].items():
        assert path not in sources or sources[path] == expected, path
        sources[path] = expected
    memory = memories[module] = read(WORK + module + '-windows-memory-2048.json')
    assert memory['exitCode'] == 0
    assert memory['internalMemoryCapMiB'] == memory['windowsJobMemoryCapMiB'] == 2048
    assert memory['peakJobMemoryMiB'] <= 2052
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-2048.json']:
        evidence[WORK + module + suffix] = digest(WORK + module + suffix)
    for imported, expected in record['importGraph'].items():
        path = 'lean/' + imported.replace('.', '/') + '.lean'
        code = without_comments((ROOT / path).read_text(encoding='utf8'))
        actual = re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M)
        assert actual == expected, imported
assert len(sources) == 25
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    code = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', code), path
query = (ROOT / 'lean/AuditSet1ChallengeLedger.lean').read_text(encoding='utf8')
names = PRINT.findall(query)
assert len(names) == len(set(names)) == 205
assert names[:167] == component['theoremNames']
new_names = []
for module, count in zip(modules[:2], [30, 8], strict=True):
    code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
    namespace, = re.findall(r'^namespace (\S+)', code, re.M)
    local = re.findall(r'^theorem (\w+)', code, re.M)
    assert len(local) == count
    new_names.extend(namespace + '.' + name for name in local)
assert names[167:] == new_names
log = (ROOT / (WORK + modules[-1] + '.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
    for p in sorted((ROOT / (BASE + 'challenge-ecb-development')).iterdir())
    if p.is_file() and any(p.name.startswith(module + '-') for module in modules)}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5] + '.lean.txt') == read(path)['sourceSha256']
retained = [BASE + 'checkpoint_challenge_ecb_entry.py', BASE + 'run_challenge_ecb_source.py', BASE + 'run_challenge_ecb_with_os_cap.py',
    'docs/CHALLENGE_ECB_ENTRY_ACCEPTANCE.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True,
    pureMathematicsOnly=True, toolchain='leanprover/lean4:v4.35.0-rc3',
    theoremNames=names, checkedExactNames=205,
    newProofNames=new_names, newProofDeclarations=38,
    sourceSha256=sources, freshlyCompiledSourceModules=modules,
    sourceChecks=records, windowsMemoryChecks=memories, axiomDependencies=axioms,
    sourceCheckEvidenceSha256=evidence, developmentEvidenceSha256=development,
    retainedEvidenceSha256={path: digest(path) for path in retained},
    componentReceiptSha256={COMPONENT: digest(COMPONENT)},
    completeS1R2=True, completeS1R1Reused=True,
    wholeManualNestedPairCount=True,
    completeStreamingInsertionRankAndStableTies=True,
    strictParseAlignedPositiveFilterAndOrigin=True,
    totalOnValidInputAndEveryPositiveCandidateRetained=True,
    finitePairOutputAndInsertionComparisonBudgets=True,
    explicitWholeBadEventsForChallenges=list(range(1,9)),
    deterministicBadEventsEmptyOnStatedDomains=True,
    heuristicDataAdmissionProbabilityClaimed=False,
    universalEnglishIdentifiabilityClaimed=False,
    universalModeIdentificationClaimed=False,
    nativeRouteParityFreshlyChecked=False,
    challenge9OrderedDispositionAccepted=False,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    finalNewSourceCompilerSeconds=round(sum(records[m]['compilerSeconds'] for m in modules[:2]), 3),
    finalExactNameQueryCompilerSeconds=records[modules[-1]]['compilerSeconds'],
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    completeR104e2=False, completeMathematics=False, completeGoal=False,
    nextTask='R10.4e.2/D1/9')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=205,
    newProofDeclarations=38, sourceClosure=len(sources), completeS1R2=True,
    completeChallengeLedger=False, next='R10.4e.2/D1/9')))

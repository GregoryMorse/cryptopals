"""Accept the actual public-state continuation/search component; mathematics only."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'challenge-set4-source/'
TARGET = 'docs/benchmarks/challenge-set4-d29-entry-math-proofs.json'
PAPERS = 'docs/benchmarks/paper-scope-p1-p15.json'
PRIOR = 'docs/benchmarks/challenge-set4-d25-entry-math-proofs.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, THEOREM, NAMESPACE, without_comments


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
papers, prior = read(PAPERS), read(PRIOR)
assert papers['passed'] and prior['passed'] and prior['completeD25']
modules = ['LengthExtensionEntry', 'AuditSet4EntryD29']
legacy = ['MerkleDamgard', 'Solution4_28', 'Solution4_29', 'Solution4_30']
sources, records, memories, evidence = {}, {}, {}, {}
for module in modules:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    assert record['sourceSha256'] == digest('lean/' + module + '.lean') == digest(WORK + module + '.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines'] == 0
    for source, expected in record['projectDependencySha256'].items():
        assert source not in sources or sources[source] == expected
        sources[source] = expected
    memory = memories[module] = read(WORK + module + '-windows-memory-2048.json')
    assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == memory['windowsJobMemoryCapMiB'] == 2048
    assert memory['peakJobMemoryMiB'] <= 2052
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-2048.json']:
        evidence[WORK + module + suffix] = digest(WORK + module + suffix)
    for imported, expected in record['importGraph'].items():
        code = without_comments((ROOT / ('lean/' + imported.replace('.', '/') + '.lean')).read_text(encoding='utf8'))
        assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == expected
reused, legacy_evidence, without_job_record = {}, {}, []
for module in legacy:
    file = BASE + 'paper-p1-p15-source/' + module + '.json'
    record = reused[module] = read(file)
    source = 'lean/' + module + '.lean'
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['diagnosticLines'] == 0
    assert record['memoryCapMiB'] == 2048
    assert digest(source) == record['sourceSha256'] == papers['sourceSha256'][source] == sources[source]
    for suffix in ['.json', '.log']:
        path = BASE + 'paper-p1-p15-source/' + module + suffix
        legacy_evidence[path] = digest(path)
    memory = BASE + 'paper-p1-p15-source/' + module + '-windows-memory-2048.json'
    if (ROOT / memory).is_file():
        legacy_evidence[memory] = digest(memory)
    else:
        without_job_record.append(module)
assert not set(sources).intersection(state['protectedSourceSha256'])
for source in sources:
    code = without_comments((ROOT / source).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', code), source
names = PRINT.findall((ROOT / 'lean/AuditSet4EntryD29.lean').read_text(encoding='utf8'))
assert len(names) == len(set(names)) == 51
scanned, new_names = [], []
for module in legacy + modules[:1]:
    code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
    namespace, = NAMESPACE.findall(code)
    local = [namespace + '.' + name for name in THEOREM.findall(code)]
    scanned.extend(local)
    if module == 'LengthExtensionEntry':
        new_names.extend(local)
assert set(scanned) == set(names) and len(new_names) == 20
log = (ROOT / (WORK + 'AuditSet4EntryD29.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name, used)
    axioms[name] = sorted(used)
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
               for p in sorted((ROOT / (BASE + 'challenge-set4-development')).iterdir())
               if p.is_file() and any(p.name.startswith(module + '-') for module in modules)}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5] + '.lean.txt') == read(path)['sourceSha256']
retained = [BASE + 'checkpoint_challenge_set4_d29.py', BASE + 'run_challenge_set4_d29_source.py',
            BASE + 'run_challenge_set4_d29_with_os_cap.py', 'docs/CHALLENGE_SET4_D29_ACCEPTANCE.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
               toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names),
               newProofNames=new_names, newProofDeclarations=len(new_names), sourceSha256=sources,
               sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
               reusedExactSourceChecks=reused, reusedSourceCheckEvidenceSha256=legacy_evidence,
               reusedModulesWithoutStandaloneWindowsRecord=without_job_record,
               priorReceiptSha256={PAPERS: digest(PAPERS), PRIOR: digest(PRIOR)},
               developmentEvidenceSha256=development, axiomDependencies=axioms,
               retainedEvidenceSha256={p: digest(p) for p in retained},
               completeD29=True, completePublicStateCandidateConstruction=True,
               inRangeTrueLengthSuccessDerived=True, everyReturnedCandidateAcceptedAndNew=True,
               uniqueGuessedLengthAssumed=False, finiteVerifierQueryCap='guesses.length',
               continuationCompressionCap='guesses.length * ((suffix.length + 72) / 64)',
               verifierPrivateWorkIncludedInCompressionCap=False,
               hashCollisionResistanceOrUnforgeabilityClaimed=False,
               nativeCodeChanged=False, nativeCodeExecuted=False,
               reservedSourceSha256=state['protectedSourceSha256'],
               freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
               completeS4R1=False, completeR104e2=False, completeMathematics=False, completeGoal=False,
               nextTask='R10.4e.2/D1/S4-R1/D31')
if mode == 'finish':
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names),
                      newDeclarations=len(new_names), completeD29=True, completeS4R1=False)))

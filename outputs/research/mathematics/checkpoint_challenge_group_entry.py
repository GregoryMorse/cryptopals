"""Accept counted group arithmetic and complete public-input group readout."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'challenge-set5-source/'
TARGET = 'docs/benchmarks/challenge-set5-group-entry-math-proofs.json'
PRIOR = 'docs/benchmarks/challenge-set4-entry-math-proofs.json'
PAPERS = 'docs/benchmarks/paper-scope-p1-p15.json'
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
assert prior['passed'] and prior['completeS4R1'] and papers['passed']
sources = dict(prior['sourceSha256'])
records, memories, evidence = {}, {}, {}
modules = ['GroupEntry', 'GroupFailureLedger', 'AuditGroupEntry']
for module in modules:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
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
legacy = ['ModularArithmetic', 'Solution5_33', 'Solution5_34', 'Solution5_35']
reused, reused_evidence, without_job_record = {}, {}, []
for module in legacy:
    record = reused[module] = read(BASE + 'paper-p1-p15-source/' + module + '.json')
    source = 'lean/' + module + '.lean'
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['diagnosticLines'] == 0
    assert record['memoryCapMiB'] == 2048 and digest(source) == record['sourceSha256'] == papers['sourceSha256'][source] == sources[source]
    for suffix in ['.json', '.log']:
        path = BASE + 'paper-p1-p15-source/' + module + suffix
        reused_evidence[path] = digest(path)
    memory = BASE + 'paper-p1-p15-source/' + module + '-windows-memory-2048.json'
    if (ROOT / memory).is_file(): reused_evidence[memory] = digest(memory)
    else: without_job_record.append(module)
assert not set(sources).intersection(state['protectedSourceSha256'])
for path in sources:
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', without_comments((ROOT / path).read_text(encoding='utf8'))), path
names = PRINT.findall((ROOT / 'lean/AuditGroupEntry.lean').read_text(encoding='utf8'))
assert len(names) == len(set(names)) == 63
scanned, new_names = [], []
for module in legacy + modules[:2]:
    code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
    namespace, = NAMESPACE.findall(code)
    local = [namespace + '.' + name for name in THEOREM.findall(code)]
    scanned.extend(local)
    if module in modules[:2]: new_names.extend(local)
assert set(scanned) == set(names) and len(new_names) == 34
log = (ROOT / (WORK + 'AuditGroupEntry.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
               for p in sorted((ROOT / (BASE + 'challenge-set5-development')).iterdir())
               if p.is_file() and any(p.name.startswith(module + '-') for module in modules)}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5] + '.lean.txt') == read(path)['sourceSha256']
retained = [BASE + 'checkpoint_challenge_group_entry.py', BASE + 'run_challenge_set5_group_source.py',
            BASE + 'run_challenge_set5_group_with_os_cap.py', 'docs/CHALLENGE_SET5_GROUP_MATHEMATICS.md']
prior_names = set()
for path in ['docs/benchmarks/challenge-ecb-entry-math-proofs.json', 'docs/benchmarks/challenge-set2-entry-math-proofs.json',
             'docs/benchmarks/challenge-set3-entry-math-proofs.json', PRIOR]: prior_names.update(read(path)['theoremNames'])
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names), newProofNames=new_names,
    newProofDeclarations=len(new_names), checkedReceiptUnionNames=len(prior_names | set(names)), sourceSha256=sources,
    sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
    reusedExactSourceChecks=reused, reusedSourceCheckEvidenceSha256=reused_evidence,
    reusedModulesWithoutStandaloneWindowsRecord=without_job_record, developmentEvidenceSha256=development,
    axiomDependencies=axioms, retainedEvidenceSha256={p: digest(p) for p in retained},
    priorReceiptSha256={PRIOR: digest(PRIOR), PAPERS: digest(PAPERS)}, completeG33=True,
    countedHalvingAlgorithmEqualsManualPower=True, logarithmicMultiplicationCountProved=True,
    arithmeticOperationCountNotBitCost=True, completePublicInputReadoutAndCandidates=True,
    zeroExponentsAndAllParitiesCovered=True, noPrimalityAssumptionForAlgebra=True,
    oneSidedCandidateSetNotSilentlyUnique=True, threeWholeBadEventsEmpty=True,
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'],
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691, completeR104e2=False,
    completeMathematics=False, completeGoal=False, nextTask='R10.4e.2/D1/F04/36')
if mode == 'finish': (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names), newDeclarations=len(new_names),
    receiptUnionNames=receipt['checkedReceiptUnionNames'], sourceUnion=len(sources), completeG33=True)))

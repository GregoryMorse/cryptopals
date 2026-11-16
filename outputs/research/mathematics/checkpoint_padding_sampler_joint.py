"""Accept the joint bounded fixed-block sampler and full source-event probability law."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'padding-sampler-joint-source/'
TARGET = 'docs/benchmarks/padding-sampler-joint-math-proofs.json'
PRIOR = 'docs/benchmarks/padding-bounded-sampler-math-proofs.json'
PAPERS = 'docs/benchmarks/paper-scope-all-43.json'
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
assert state['liveOwnedProcess'] is None and state.get('liveOwnedSourceBuild') is None
verify(state['protectedSourceSha256'])
prior, papers = read(PRIOR), read(PAPERS)
assert prior['passed'] and prior['completeR47C1'] and papers['passed']
baseline = dict(papers['sourceSha256'])
for path, expected in prior['sourceSha256'].items():
    assert path not in baseline or baseline[path] == expected
    baseline[path] = expected
sources = dict(prior['sourceSha256'])
fresh = ['UniformBelowProduct', 'UniformBelowTransfer', 'UniformBelowLayout', 'PaddingSampler128', 'AuditPaddingSamplerJoint']
new = fresh[:-1]
legacy = []
assert set(fresh) <= set(read(BASE + 'padding-sampler-joint-registration.json')['allowedModules'])
records, memories, evidence = {}, {}, {}
for module in fresh:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    assert record['sourceSha256'] == digest('lean/' + module + '.lean') == digest(WORK + module + '.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines'] == 0
    for source, expected in record['projectDependencySha256'].items():
        assert source not in sources or sources[source] == expected
        sources[source] = expected
        if source not in {'lean/' + m + '.lean' for m in fresh}:
            assert baseline[source] == expected, ('Unaccepted reused source', source)
    choices = [read(p.relative_to(ROOT).as_posix()) for p in (ROOT / WORK).glob(module + '-windows-memory-*.json')]
    successful = [m for m in choices if m['exitCode'] == 0]
    assert successful
    memory = memories[module] = successful[-1]
    assert memory['internalMemoryCapMiB'] == 2048
    assert memory['windowsJobMemoryCapMiB'] in [2048, 3072, 4096]
    assert memory['peakJobMemoryMiB'] <= memory['windowsJobMemoryCapMiB'] + 4
    for suffix in ['.json', '.log', '.lean.txt']:
        evidence[WORK + module + suffix] = digest(WORK + module + suffix)
    for p in (ROOT / WORK).glob(module + '-windows-memory-*.json'):
        path = p.relative_to(ROOT).as_posix()
        evidence[path] = digest(path)
    for imported, expected in record['importGraph'].items():
        code = without_comments((ROOT / ('lean/' + imported.replace('.', '/') + '.lean')).read_text(encoding='utf8'))
        assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == expected
assert not set(sources).intersection(state['protectedSourceSha256'])
verify(sources)
for path in sources:
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', without_comments((ROOT / path).read_text(encoding='utf8'))), path
names = PRINT.findall((ROOT / 'lean/AuditPaddingSamplerJoint.lean').read_text(encoding='utf8'))
scanned, new_names = [], []
for module in legacy + new:
    code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
    namespace, = NAMESPACE.findall(code)
    local = [namespace + '.' + name for name in THEOREM.findall(code)]
    scanned.extend(local)
    if module in new: new_names.extend(local)
assert set(scanned) == set(names) and len(names) == len(set(names)) == 41 and len(new_names) == 41
log = (ROOT / (WORK + 'AuditPaddingSamplerJoint.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
               for p in sorted((ROOT / (BASE + 'padding-sampler-joint-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        snapshot = path[:-5] + '.lean.txt'
        if (ROOT / snapshot).exists(): assert digest(snapshot) == read(path)['sourceSha256']
retained = [BASE + p for p in ['checkpoint_padding_sampler_joint.py', 'run_padding_sampler_joint_source.py',
    'run_padding_sampler_joint_with_os_cap.py', 'padding-sampler-joint-registration.json']]
retained += ['docs/PADDING47_JOINT_SAMPLER_WORK.md']
prior_names = set()
for path in ['docs/benchmarks/challenge-ecb-entry-math-proofs.json', 'docs/benchmarks/challenge-set2-entry-math-proofs.json',
             'docs/benchmarks/challenge-set3-entry-math-proofs.json', 'docs/benchmarks/challenge-set4-entry-math-proofs.json',
             'docs/benchmarks/challenge-set5-group-entry-math-proofs.json',
             'docs/benchmarks/challenge-set5-srp-entry-math-proofs.json',
             'docs/benchmarks/challenge-set5-rsa-entry-math-proofs.json',
             'docs/benchmarks/challenge-set6-signature-entry-math-proofs.json',
             'docs/benchmarks/challenge-set6-signature-byte-math-proofs.json',
             'docs/benchmarks/challenge-set6-parity-entry-math-proofs.json',
             'docs/benchmarks/padding-band-progress-math-proofs.json', 'docs/benchmarks/padding-controller47-entry-math-proofs.json', 'docs/benchmarks/padding-search-completion-math-proofs.json', PRIOR]: prior_names.update(read(path)['theoremNames'])
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names),
    newProofNames=new_names, newProofDeclarations=len(new_names), checkedReceiptUnionNames=len(prior_names | set(names)),
    sourceSha256=sources, sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
    reusedExactSourceReceiptSha256={PRIOR: digest(PRIOR), PAPERS: digest(PAPERS)},
    developmentEvidenceSha256=development, axiomDependencies=axioms,
    retainedEvidenceSha256={p: digest(p) for p in retained}, completeR47C1=True, completeR47C2=False, completeR47C3=False, completeR47C=False,
    completeManualBoundedSampler=True, exactSingleRequestUniformCountLaw=True,
    exactJointConditionalUniformLaw=True, independentMultiRequestLawProved=True,
    finiteSingleStreamLayoutProved=True, exactConsumedAndReservedWordBounds=True,
    fixedBlockSamplerExhaustion129BitCountBound=True, acceptedBadEventTransportProved=True,
    wholeUniformSourceSeparation128BitCountBound=True, wholeUniformSourceSeparation128BitRationalBound=True,
    binaryWordSpaceBoundsDischarged=True, sourceDerivedUniqueCompatibilityProved=True,
    selectedSourcePolicy='disjoint fixed-size source blocks with unused words reserved/discarded',
    stoppedSharedStreamLawJoined=False, variableConsumedOffsetSamplerCertified=False,
    completeR47C2Sampler=True, boundedSamplerUniformLawProved=True,
    wholeAlgorithm128BitFailureBoundProved=False, operationalFallbackImplementedOrCertified=False,
    wholeControllerConvergenceClaimed=False, efficientControllerReadoutProved=False,
    acceptedJointSamplerMathematicsOnly=True,
    completeChallenge47=False, completeChallenge48=False, completeF07=False,
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'],
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691, completeR104e2=False,
    completeMathematics=False, completeGoal=False, nextTask='R10.4e.2/D1/F07/47')
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names), newDeclarations=len(new_names),
    receiptUnionNames=receipt['checkedReceiptUnionNames'], sourceUnion=len(sources), freshSourceChecks=len(fresh))))

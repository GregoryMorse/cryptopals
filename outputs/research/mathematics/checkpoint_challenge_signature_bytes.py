"""Accept the full integer-window to actual decoded-byte-prefix bridge."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'signature-bytes-source/'
PRIOR = 'docs/benchmarks/challenge-set6-signature-entry-math-proofs.json'
TARGET = 'docs/benchmarks/challenge-set6-signature-byte-math-proofs.json'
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
prior = read(PRIOR)
assert prior['passed'] and prior['completeF06Sources']
sources = dict(prior['sourceSha256'])
records, memories, evidence = {}, {}, {}
for module in ['SignatureBytesEntry', 'AuditSignatureBytesEntry']:
    record = records[module] = read(WORK + module + '.json')
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation'] and record['memoryCapMiB'] == 2048
    verify(record['projectDependencySha256'])
    assert record['sourceSha256'] == digest('lean/' + module + '.lean') == digest(WORK + module + '.lean.txt')
    assert module.startswith('Audit') or record['diagnosticLines'] == 0
    for source, expected in record['projectDependencySha256'].items():
        assert source not in sources or sources[source] == expected
        if source not in ['lean/SignatureBytesEntry.lean', 'lean/AuditSignatureBytesEntry.lean']:
            assert prior['sourceSha256'][source] == expected
        sources[source] = expected
    memory = memories[module] = read(WORK + module + '-windows-memory-4096.json')
    assert memory['exitCode'] == 0 and memory['internalMemoryCapMiB'] == 2048
    assert memory['windowsJobMemoryCapMiB'] == 4096 and memory['peakJobMemoryMiB'] <= 4100
    for suffix in ['.json', '.log', '.lean.txt', '-windows-memory-4096.json']:
        evidence[WORK + module + suffix] = digest(WORK + module + suffix)
    for imported, expected in record['importGraph'].items():
        code = without_comments((ROOT / ('lean/' + imported.replace('.', '/') + '.lean')).read_text(encoding='utf8'))
        assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == expected
verify(sources)
assert not set(sources) & set(state['protectedSourceSha256'])
for path in sources:
    assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', without_comments((ROOT / path).read_text(encoding='utf8'))), path
names = PRINT.findall((ROOT / 'lean/AuditSignatureBytesEntry.lean').read_text(encoding='utf8'))
code = without_comments((ROOT / 'lean/SignatureBytesEntry.lean').read_text(encoding='utf8'))
namespace, = NAMESPACE.findall(code)
assert set(names) == {namespace + '.' + n for n in THEOREM.findall(code)} and len(names) == 6
log = (ROOT / (WORK + 'AuditSignatureBytesEntry.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
               for p in sorted((ROOT / (BASE + 'signature-bytes-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        snapshot = path[:-5] + '.lean.txt'
        if (ROOT / snapshot).exists(): assert digest(snapshot) == read(path)['sourceSha256']
retained = [BASE + p for p in ['checkpoint_challenge_signature_bytes.py', 'run_signature_bytes_source.py',
    'run_signature_bytes_with_os_cap.py', 'signature-bytes-registration.json']]
retained += ['docs/CHALLENGE_SET6_SIGNATURE_BYTES_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=6,
    newProofNames=names, newProofDeclarations=6, checkedReceiptUnionNames=prior['checkedReceiptUnionNames'] + 6,
    sourceSha256=sources, sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
    reusedExactSourceReceiptSha256={PRIOR: digest(PRIOR)}, developmentEvidenceSha256=development,
    axiomDependencies=axioms, retainedEvidenceSha256={p: digest(p) for p in retained},
    completeF06ByteBridge=True, completeBoundedFixedWidthDecode=True,
    integerWindowImpliesActualBytePrefix=True, actualManualModularVerifierIncluded=True,
    wholeWrongOrNoBytePrefixEventEmpty=True,
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'],
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691, completeR104e2=False,
    completeMathematics=False, completeGoal=False, nextTask='R10.4e.2/D1/F07/46')
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=6, newDeclarations=6,
    receiptUnionNames=receipt['checkedReceiptUnionNames'], sourceUnion=len(sources), completeF06ByteBridge=True)))

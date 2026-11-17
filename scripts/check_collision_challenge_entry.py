"""Verify exact mathematical source, name, and axiom evidence for F09."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, THEOREM, NAMESPACE, without_comments

ROOT = Path(__file__).resolve().parents[1]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'collision-challenge-entry-source/'
TARGET = 'docs/benchmarks/challenge-set7-collision-entry-math-proofs.json'
PAPERS = 'docs/benchmarks/paper-scope-all-43.json'
FRESH = ['CollisionChallengeEntry', 'CollisionArbitraryTarget', 'CollisionArbitraryTargetWork', 'AuditCollisionChallengeEntry']


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT / path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


def check(mode):
    assert mode in ['finish', 'verify']
    state = read(BASE + 'controller-wip.json')
    assert state['liveOwnedProcess'] is None
    verify(state['protectedSourceSha256'])
    papers = read(PAPERS)
    assert papers['passed']
    sources, records, memories, evidence = {}, {}, {}, {}
    for module in FRESH:
        record = records[module] = read(WORK + module + '.json')
        assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
        assert record['memoryCapMiB'] == 2048
        assert record['sourceSha256'] == digest('lean/' + module + '.lean') == digest(WORK + module + '.lean.txt')
        assert module.startswith('Audit') or record['diagnosticLines'] == 0
        verify(record['projectDependencySha256'])
        verify(record['importedArtifactSha256'])
        for path, expected in record['projectDependencySha256'].items():
            assert path not in sources or sources[path] == expected
            sources[path] = expected
            if path not in {'lean/' + name + '.lean' for name in FRESH}:
                assert papers['sourceSha256'][path] == expected
        for imported, imports in record['importGraph'].items():
            source = 'lean/' + imported.replace('.', '/') + '.lean'
            code = without_comments((ROOT / source).read_text(encoding='utf8'))
            assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == imports
        passed = [read(p.relative_to(ROOT).as_posix()) for p in (ROOT / WORK).glob(module + '-windows-memory-*.json')
                  if read(p.relative_to(ROOT).as_posix())['exitCode'] == 0]
        assert passed
        memory = memories[module] = passed[-1]
        assert memory['internalMemoryCapMiB'] == 2048 and memory['windowsJobMemoryCapMiB'] in [2048, 3072]
        assert memory['peakJobMemoryMiB'] <= memory['windowsJobMemoryCapMiB'] + 4
        for suffix in ['.json', '.log', '.lean.txt']:
            path = WORK + module + suffix
            evidence[path] = digest(path)
        for p in (ROOT / WORK).glob(module + '-windows-memory-*.json'):
            path = p.relative_to(ROOT).as_posix()
            evidence[path] = digest(path)
    assert not set(sources).intersection(state['protectedSourceSha256'])
    for path in sources:
        assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', without_comments((ROOT / path).read_text(encoding='utf8'))), path
    names = PRINT.findall((ROOT / 'lean/AuditCollisionChallengeEntry.lean').read_text(encoding='utf8'))
    scanned, new_names = [], []
    for module in ['CollisionChallengeEntry', 'CollisionArbitraryTarget', 'CollisionArbitraryTargetWork', 'CollisionJouxController', 'CollisionCascadePublic', 'CollisionCascadeTree', 'CollisionExpandableSelection', 'CollisionPaperErrata', 'CollisionReliabilityPublic', 'CollisionDynamicHerding']:
        code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
        namespace, = NAMESPACE.findall(code)
        local = [namespace + '.' + name for name in THEOREM.findall(code)]
        scanned.extend(local)
        if module in FRESH: new_names.extend(local)
    assert set(scanned) == set(names) and len(names) == len(set(names))
    log = (ROOT / (WORK + 'AuditCollisionChallengeEntry.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {}
    for name, raw in found:
        used = {part.strip() for part in raw.split(',') if part.strip()}
        assert used <= ALLOWED_AXIOMS
        axioms[name] = sorted(used)
    development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
                   for p in sorted((ROOT / (BASE + 'collision-challenge-entry-development')).iterdir()) if p.is_file()}
    retained = ['scripts/check_collision_challenge_entry.py', 'docs/CHALLENGE_SET7_COLLISION_MATHEMATICS.md']
    retained += [BASE + p for p in ['run_collision_challenge_entry_source.py', 'run_collision_challenge_entry_with_os_cap.py',
                                   'collision-challenge-entry-registration.json']]
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names),
        newProofNames=new_names, newProofDeclarations=len(new_names), sourceSha256=sources,
        sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
        reusedExactSourceReceiptSha256={PAPERS: digest(PAPERS)}, axiomDependencies=axioms,
        developmentEvidenceSha256=development, retainedEvidenceSha256={p: digest(p) for p in retained},
        completeF09MathematicalDispositions=True, completeMulticollisionAndCascadeReadout=True,
        completeArbitraryTargetSecondPreimage=True, completeDynamicAndPairwiseHerding=True, fullFailureAndWorkProved=True,
        conditionalWholeFailureBoundProved=True, concreteTruncatedAESFreshCoordinateLawProved=False,
        nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'],
        freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
        completeR104e2=False, completeMathematics=False, completeGoal=False,
        deferredChallengeIds=[47, 48], nextTask='R10.4e.2/D1/F10/55')
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names),
                         newDeclarations=len(new_names), sourceUnion=len(sources), freshSourceChecks=len(FRESH))))


if __name__ == '__main__':
    check(sys.argv[1])

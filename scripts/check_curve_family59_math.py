"""Verify the complete curve-family mathematics under explicit observation laws."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, THEOREM, NAMESPACE, without_comments

ROOT = Path(__file__).resolve().parents[1]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'curve-family59-source/'
TARGET = 'docs/benchmarks/curve-family59-math-proofs.json'
PAPERS = 'docs/benchmarks/paper-scope-all-43.json'
FRESH = ['CurveObservation59', 'CurveFamilyReadout59', 'CurvePointAdmission59', 'CurveTrialBlocks59', 'CurveTrialCertificates59', 'CurveFamilyPlan59', 'CurveFamilyProbability59', 'CurveCounterFamily59', 'CurveFamilyAdmission59', 'CurvePointPrefixes59', 'CurveChallenge59', 'CurveFamilyService59', 'AuditCurveFamily59']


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
    assert papers['passed'] and papers['allRequiredPaperSubsetsAccepted']
    baseline = dict(papers['sourceSha256'])
    reused = [PAPERS, 'docs/benchmarks/challenge57-readout-math-proofs.json', 'docs/benchmarks/curve-count59-completion-proofs.json']
    for path in reused[1:]:
        prior = read(path)
        assert prior['passed']
        baseline.update(prior['sourceSha256'])
    sources, records, memories, evidence = {}, {}, {}, {}
    for module in FRESH:
        record = records[module] = read(WORK + module + '.json')
        assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
        assert record['sourceSha256'] == digest('lean/' + module + '.lean') == digest(WORK + module + '.lean.txt')
        assert module.startswith('Audit') or record['diagnosticLines'] == 0
        verify(record['projectDependencySha256'])
        verify(record['importedArtifactSha256'])
        for path, expected in record['projectDependencySha256'].items():
            assert path not in state['protectedSourceSha256']
            assert path not in sources or sources[path] == expected
            sources[path] = expected
            if path not in {'lean/' + name + '.lean' for name in FRESH}:
                assert baseline[path] == expected
        for imported, imports in record['importGraph'].items():
            source = 'lean/' + imported.replace('.', '/') + '.lean'
            code = without_comments((ROOT / source).read_text(encoding='utf8'))
            assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == imports
        passed = [read(p.relative_to(ROOT).as_posix()) for p in (ROOT / WORK).glob(module + '-windows-memory-*.json')
                  if read(p.relative_to(ROOT).as_posix())['exitCode'] == 0]
        assert passed
        memory = memories[module] = passed[-1]
        assert memory['internalMemoryCapMiB'] == record['memoryCapMiB']
        assert memory['internalMemoryCapMiB'] in [2048, 3072, 4096]
        assert memory['windowsJobMemoryCapMiB'] in [2048, 3072, 4096, 6144, 8192]
        assert memory['peakJobMemoryMiB'] <= memory['windowsJobMemoryCapMiB'] + 4
        for suffix in ['.json', '.log', '.lean.txt']:
            path = WORK + module + suffix
            evidence[path] = digest(path)
        for p in (ROOT / WORK).glob(module + '-windows-memory-*.json'):
            path = p.relative_to(ROOT).as_posix()
            evidence[path] = digest(path)
    for path in sources:
        assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b', without_comments((ROOT / path).read_text(encoding='utf8'))), path
    names = PRINT.findall((ROOT / 'lean/AuditCurveFamily59.lean').read_text(encoding='utf8'))
    scanned = []
    for module in FRESH[:-1]:
        code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
        namespace, = NAMESPACE.findall(code)
        scanned.extend(namespace + '.' + name for name in THEOREM.findall(code))
    counter_names = read('docs/benchmarks/curve-count59-completion-proofs.json')['theoremNames']
    assert set(scanned) | set(counter_names) == set(names) and len(names) == len(set(names))
    log = (ROOT / (WORK + 'AuditCurveFamily59.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {}
    for name, raw in found:
        used = {part.strip() for part in raw.split(',') if part.strip()}
        assert used <= ALLOWED_AXIOMS
        axioms[name] = sorted(used)
    development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
                   for p in sorted((ROOT / (BASE + 'curve-family59-development')).iterdir()) if p.is_file()}
    retained = ['scripts/check_curve_family59_math.py', 'docs/CURVE_FAMILY59_MATHEMATICS.md']
    retained += [BASE + p for p in ['curve-family59-public-points.py', 'curve-family59-public-points.json', 'prepare_curve_point_prefixes59.py', 'prepare_curve_trial_certificates59.py', 'run_curve_family59_source.py', 'run_curve_family59_with_os_cap.py',
                                   'curve-family59-registration.json']]
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names),
        newProofNames=scanned, newProofDeclarations=len(scanned), sourceSha256=sources,
        sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
        reusedExactSourceReceiptSha256={path: digest(path) for path in reused}, axiomDependencies=axioms,
        developmentEvidenceSha256=development, retainedEvidenceSha256={p: digest(p) for p in retained},
        completeIndexedFamilyReadout59=True, fullPointEncodingInjective=True,
        sourcePointSelectionAndPracticalWorkProved=True, canonicalObservationDomainFinite=True,
        cofactorWitnessNotAssumed=True, cyclicGroupAssumptionAbsent=True,
        computedCardinalitiesNotRuntimeFixtures=True, bothOriginalCounterRoutesJoined=True,
        manualCanonicalRootSignsCovered=True, publishedCoordinateTestBudget=32,
        wholeFailureIncludesNoAnswer=True, conditionalTagPairLawExplicit=True,
        unconditionalTagProbabilityClaimed=False,
        nativeCodeChanged=False, nativeCodeExecuted=False, nativeAdapterRequired=True,
        reservedSourceSha256=state['protectedSourceSha256'], freshCombinedSourceBuild=False,
        publishedCombinedBaseline=8691, completeF14MathematicalDispositions=True,
        completeR104e2=False, completeMathematics=False, completeGoal=False,
        deferredChallengeIds=[47, 48], nextTask='R10.4e.2/D1/F14: finish complete challenge-59 mathematical disposition before 60')
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names),
                         sourceUnion=len(sources), freshSourceChecks=len(FRESH), acceptsChallenge59=False)))


if __name__ == '__main__':
    check(sys.argv[1])

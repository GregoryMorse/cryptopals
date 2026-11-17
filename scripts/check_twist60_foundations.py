"""Check a partial mathematical checkpoint; never accept challenge 60."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, PRINT, THEOREM, NAMESPACE, without_comments

ROOT = Path(__file__).resolve().parents[1]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'twist-readout60-source/'
TARGET = 'docs/benchmarks/twist60-foundations-math-proofs.json'
FRESH = ['TwistParameters60', 'TwistCoordinateFiber60', 'TwistReadoutScan60',
    'TwistTrialContinuation60', 'TwistTrialCertificates60', 'TwistOrder60', 'TwistPlan60',
    'TwistManualPredicate60', 'TwistPointSource60', 'TwistPointExact60', 'TwistCoordinateScan60',
    'TwistCorrelation60', 'TwistParityTags60', 'TwistObserved60', 'TwistCompletion60',
    'TwistReadoutProbability60', 'AuditTwistFoundations60']
REUSED = ['docs/benchmarks/paper-scope-all-43.json',
    'docs/benchmarks/challenge57-readout-math-proofs.json',
    'docs/benchmarks/challenge58-readout-math-proofs.json',
    'docs/benchmarks/curve-count59-completion-proofs.json',
    'docs/benchmarks/curve-family59-math-proofs.json']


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
    baseline = {}
    for path in REUSED:
        receipt = read(path)
        assert receipt['passed']
        baseline.update(receipt['sourceSha256'])
    fresh_sources = {'lean/' + module + '.lean' for module in FRESH}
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
            if path not in fresh_sources:
                assert baseline[path] == expected
        for imported, imports in record['importGraph'].items():
            source = 'lean/' + imported.replace('.', '/') + '.lean'
            code = without_comments((ROOT / source).read_text(encoding='utf8'))
            assert re.findall(r'^(?:public )?import ([\w.]+)\s*$', code, re.M) == imports
        memory_files = sorted((ROOT / WORK).glob(module + '-windows-memory-*.json'))
        passed = [read(p.relative_to(ROOT).as_posix()) for p in memory_files
            if read(p.relative_to(ROOT).as_posix())['exitCode'] == 0]
        assert passed
        memory = memories[module] = passed[-1]
        assert memory['internalMemoryCapMiB'] == record['memoryCapMiB']
        assert memory['peakJobMemoryMiB'] <= memory['windowsJobMemoryCapMiB'] + 4
        for suffix in ['.json', '.log', '.lean.txt']:
            path = WORK + module + suffix
            evidence[path] = digest(path)
        for path in memory_files:
            relative = path.relative_to(ROOT).as_posix()
            evidence[relative] = digest(relative)
    for path in sources:
        assert not re.search(r'\b(?:sorry|admit|axiom|native_decide)\b',
            without_comments((ROOT / path).read_text(encoding='utf8'))), path
    names = PRINT.findall((ROOT / 'lean/AuditTwistFoundations60.lean').read_text(encoding='utf8'))
    scanned, queried = [], []
    for module in FRESH[:-1]:
        code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
        namespace, = NAMESPACE.findall(code)
        endpoints = [namespace + '.' + name for name in THEOREM.findall(code)]
        scanned.extend(endpoints)
        # These two endpoints depend on every checked numerical block/group.
        # All numerical declarations are kernel-checked; query their combined
        # axiom closure rather than printing thousands of duplicate closures.
        if module == 'TwistTrialCertificates60':
            queried += [namespace + '.completed', namespace + '.manual_twist_factors']
        else:
            queried.extend(endpoints)
    assert queried == names and len(names) == len(set(names))
    log = (ROOT / (WORK + 'AuditTwistFoundations60.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    axioms = {}
    for name, raw in found:
        used = {part.strip() for part in raw.split(',') if part.strip()}
        assert used <= ALLOWED_AXIOMS
        axioms[name] = sorted(used)
    development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
        for p in sorted((ROOT / (BASE + 'twist-readout60-development')).iterdir()) if p.is_file()}
    retained = ['scripts/check_twist60_foundations.py', 'docs/TWIST60_FOUNDATIONS.md']
    retained += [BASE + path for path in ['prepare_twist_trial_certificates60.py',
        'run_twist_readout60_source.py', 'run_twist_readout60_with_os_cap.py',
        'twist-readout60-registration.json']]
    receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
        toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=names, checkedExactNames=len(names),
        newProofDeclarations=len(scanned), newProofNames=scanned, sourceSha256=sources,
        sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
        reusedExactSourceReceiptSha256={p: digest(p) for p in REUSED}, axiomDependencies=axioms,
        developmentEvidenceSha256=development, retainedEvidenceSha256={p: digest(p) for p in retained},
        computedOriginalCounterAndTwistCount=True, manualTrialProgramCertified=True,
        manualCoordinateSourceSelection=True, successfulPointInputAbsent=True,
        originalTrialFuel=8388608, numericalBlockSize=512, certifiedTrialBlocks=2269,
        certifiedTrialGroups=142, actualTrialStepsBeforeStop=1161728,
        unusedFuelAtStop=7226880, factorListProvidedAtRuntime=False,
        reducedZeroAndSignFibersProved=True, individualCoordinateTestBudget=5,
        combinedCoordinateTestBudget=999, eightSourceTotalCoordinateTestBudget=1034,
        sourceExactOrdersProved=True, fullScalarDomainCovered=True,
        manualObservedUnsignedScansProved=True, allSignedCrtBranchesCovered=True,
        realBoundedWalkProposalConstructed=True, publicZeroAndBothLiftCompletionProved=True,
        separateParityTagClassifierProved=True, scanAndParityUnionAllocationProved=True,
        wrongUnsignedComparisons=1417906, derivedTagCollisionNumerator=2835814,
        combinedFilterToActualServiceJoined=False, actualWholeClientBadEventJoined=False,
        allBranchWorkComposed=False, fullFailureProbabilityClaimed=False,
        completeTwistFoundations60=True, completeF15R1=True, completeF15R2=True,
        completeF15MathematicalDispositions=False, acceptsChallenge60=False,
        completeMathematics=False, completeGoal=False, nativeCodeChanged=False,
        nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'],
        deferredChallengeIds=[47,48], freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
        nextTask='F15-R3: computed-count readout entry, actual combined-order filter, composed recovery and all-branch work; then F15-R4 whole failure proof')
    if mode == 'finish':
        assert not (ROOT / TARGET).exists(), 'Checked receipt is immutable'
        (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
    else:
        saved = read(TARGET)
        receipt['recordedAtUtc'] = saved['recordedAtUtc']
        assert receipt == saved
    print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(names),
        sourceChecks=len(FRESH), sourceUnion=len(sources), newProofDeclarations=len(scanned), acceptsChallenge60=False)))


if __name__ == '__main__':
    check(sys.argv[1])

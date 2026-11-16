"""Accept exact-source manual RSA, bounded fresh keys and broadcast mathematics."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE + 'rsa39-entry-source/'
TARGET = 'docs/benchmarks/challenge-set5-rsa-entry-math-proofs.json'
PRIOR = 'docs/benchmarks/challenge-set5-srp-entry-math-proofs.json'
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
registration = read(BASE + 'rsa39-entry-registration.json')
progress = read(BASE + 'rsa39-entry-build-progress.json')
assert progress['status'] == 'complete'
assert progress['completed'] == registration['missingExactSourceOrder']
assert progress['registrationSha256'] == digest(BASE + 'rsa39-entry-registration.json')
verify(registration['sourceSha256'])
prior, papers = read(PRIOR), read(PAPERS)
assert prior['passed'] and prior['completeF04Sources'] and papers['passed']
baseline = dict(papers['sourceSha256'])
for path, expected in prior['sourceSha256'].items():
    assert path not in baseline or baseline[path] == expected
    baseline[path] = expected
sources = dict(prior['sourceSha256'])
records, memories, evidence = {}, {}, {}
fresh = registration['missingExactSourceOrder'] + ['RSAEntry', 'RSAProbabilityEntry', 'AuditRSAEntry', 'AuditRSAProbabilityEntry']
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
    assert memory['windowsJobMemoryCapMiB'] in [2048, 3072, 4096, 6144]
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

audit_modules = {
    'AuditRSAEntry': ['Solution5_39', 'RSAProductPrime', 'Solution5_40', 'RSACrtManual', 'IntegerNewtonRoot', 'IntegerNewtonBroadcast', 'RSAEntry'],
    'AuditRSAProbabilityEntry': registration['completeLocalOrder'] + ['RSAProbabilityEntry'],
}
axioms, all_names, new_names = {}, set(), []
for audit, modules in audit_modules.items():
    names = PRINT.findall((ROOT / ('lean/' + audit + '.lean')).read_text(encoding='utf8'))
    scanned = []
    for module in modules:
        code = without_comments((ROOT / ('lean/' + module + '.lean')).read_text(encoding='utf8'))
        namespace, = NAMESPACE.findall(code)
        local = [namespace + '.' + name for name in THEOREM.findall(code)]
        scanned.extend(local)
        if module in ['RSAEntry', 'RSAProbabilityEntry']: new_names.extend(local)
    assert set(scanned) == set(names) and len(names) == len(set(names))
    log = (ROOT / (WORK + audit + '.log')).read_text(encoding='utf8')
    found = DEPENDENCIES.findall(log)
    assert [name for name, _ in found] == names and not DEPENDENCIES.sub('', log).strip()
    for name, raw in found:
        used = {part.strip() for part in raw.split(',') if part.strip()}
        assert used <= ALLOWED_AXIOMS
        assert name not in axioms or axioms[name] == sorted(used)
        axioms[name] = sorted(used)
    all_names.update(names)
new_names = list(dict.fromkeys(new_names))
development = {p.relative_to(ROOT).as_posix(): digest(p.relative_to(ROOT).as_posix())
               for p in sorted((ROOT / (BASE + 'rsa39-entry-development')).iterdir()) if p.is_file()}
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path and 'progress-' not in path:
        snapshot = path[:-5] + '.lean.txt'
        if (ROOT / snapshot).exists(): assert digest(snapshot) == read(path)['sourceSha256']
retained = [BASE + n for n in ['checkpoint_challenge_rsa_entry.py', 'run_rsa39_entry_source.py',
    'run_rsa39_entry_with_os_cap.py', 'build_rsa39_entry_sources.py', 'rsa39-entry-registration.json',
    'rsa39-entry-resource-profile.json', 'rsa39-entry-build-progress.json', 'rsa39-entry-reconfigure.json']]
retained += ['docs/CHALLENGE_SET5_RSA_WORK.md', 'docs/CHALLENGE_SET5_RSA_MATHEMATICS.md']
prior_names = set()
for path in ['docs/benchmarks/challenge-ecb-entry-math-proofs.json', 'docs/benchmarks/challenge-set2-entry-math-proofs.json',
             'docs/benchmarks/challenge-set3-entry-math-proofs.json', 'docs/benchmarks/challenge-set4-entry-math-proofs.json',
             'docs/benchmarks/challenge-set5-group-entry-math-proofs.json', PRIOR]: prior_names.update(read(path)['theoremNames'])
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    toolchain='leanprover/lean4:v4.35.0-rc3', theoremNames=sorted(all_names), checkedExactNames=len(all_names),
    newProofNames=new_names, newProofDeclarations=len(new_names), checkedReceiptUnionNames=len(prior_names | all_names),
    sourceSha256=sources, sourceChecks=records, windowsMemoryChecks=memories, sourceCheckEvidenceSha256=evidence,
    reusedExactSourceReceiptSha256={PRIOR: digest(PRIOR), PAPERS: digest(PAPERS)},
    sourceVerificationProvenance=dict(registeredClosure=len(registration['completeLocalOrder']),
        newlyVerifiedOldSources=registration['missingExactSourceOrder'],
        reusedRegisteredSources=[m for m in registration['completeLocalOrder'] if m not in registration['missingExactSourceOrder']],
        cachedArtifactAloneAccepted=False),
    developmentEvidenceSha256=development, axiomDependencies=axioms,
    retainedEvidenceSha256={p: digest(p) for p in retained}, completeF05Sources=True,
    completeAllResidueComputedInverseReadout=True, completeEmptyAndLeadingZeroBytes=True,
    positiveCrtExponentRepresentativeProved=True, completeReducedCrtActualNewtonBroadcast=True,
    actualNewtonFiniteRoundsProved=True, optimalNewtonRateClaimed=False,
    completeFreshKeyWrongOrNoneMeasureBound=True, fullProbabilityIncludesAllFiniteAborts=True,
    publishedPrimeThetaEstimateExplicitPremise=True, measurableIidUniformByteLawExplicitPremise=True,
    nativeCodeChanged=False, nativeCodeExecuted=False, reservedSourceSha256=state['protectedSourceSha256'],
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691, completeR104e2=False,
    completeMathematics=False, completeGoal=False, nextTask='R10.4e.2/D1/F06/41')
if mode == 'finish':
    assert not (ROOT / TARGET).exists(), 'Accepted receipt is immutable'
    (ROOT / TARGET).write_text(json.dumps(receipt, indent=2) + '\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode == 'verify', exactNames=len(all_names), newDeclarations=len(new_names),
    receiptUnionNames=receipt['checkedReceiptUnionNames'], sourceUnion=len(sources), freshSourceChecks=len(fresh))))

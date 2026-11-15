"""Check full-width parity, optional-coordinate completion and observation events."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'sign-parity-source/'
TARGET = 'docs/benchmarks/sign-parity-proofs.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, DEPENDENCIES, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path,expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected,path


mode = sys.argv[1]
assert mode in ('finish','verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE+'sign-parity-audit-plan.json')
assert plan['modules'] == ['CrossOrderSignSeparation','UnitCoordinateLadderParity','CompleteSignParity','SignParityBudget']
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 31
verify(plan['sourceSha256'])
verify(plan['baselineReceiptSha256'])
baseline = read('docs/benchmarks/mathematics-first-proofs.json')
assert all(baseline['sourceSha256'][path] == expected
    for path,expected in plan['selectedPrerequisiteSourceSha256'].items())
assert not set(plan['sourceSha256']).intersection(state['protectedSourceSha256'])
records,memories,evidence = {},{},{}
for module in [*plan['modules'],plan['auditModule']]:
    path = WORK+module+'.json'
    record = records[module] = read(path)
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == plan['sourceSha256']['lean/'+module+'.lean']
    assert record['memoryCapMiB'] == 2048 and record['explicitImportClosure']
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        assert not (ROOT/(WORK+module+'.log')).read_text(encoding='utf8').strip()
        code = without_comments((ROOT/('lean/'+module+'.lean')).read_text(encoding='utf8'))
        assert not re.search(r'\b(?:sorry|admit|axiom)\b',code)
    needed = set()
    def include(name):
        for dependency in plan['graph'][name]:
            if dependency not in needed:
                needed.add(dependency)
                include(dependency)
    include(module)
    assert {Path(path).name.split('.')[0] for path in record['importedArtifactSha256']} == needed
    for dependency in needed:
        source = 'lean/'+dependency+'.lean'
        assert record['projectDependencySha256'][source] == plan['sourceSha256'][source]
    cap = 2048 if module in ['CrossOrderSignSeparation','SignParityBudget'] else 6144
    memory_path = WORK+module+'-windows-memory-'+str(cap)+'.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap+4
    for file in [path,WORK+module+'.log',memory_path]:
        evidence[file] = digest(file)
log = (ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name,raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS
    axioms[name] = sorted(used)
development = {path.relative_to(ROOT).as_posix():digest(path.relative_to(ROOT).as_posix())
    for path in sorted((ROOT/(BASE+'sign-parity-development')).iterdir()) if path.is_file()}
assert not any(path.endswith('.setup.json') for path in development)
for path in development:
    if path.endswith('.json') and 'windows-memory' not in path:
        assert digest(path[:-5]+'.lean.txt') == read(path)['sourceSha256']
failure_path = WORK+'UnitCoordinateLadderParity-windows-memory-4096.json'
failure = read(failure_path)
assert failure['exitCode'] != 0 and failure['peakJobMemoryMiB'] >= 4095
evidence[failure_path] = digest(failure_path)
cap_draft = [path for path in development if path.endswith('.json') and
    'UnitCoordinateLadderParity-64625e0a9949-' in path and 'windows-memory' not in path]
assert cap_draft
draft_source = (ROOT/(cap_draft[0][:-5]+'.lean.txt')).read_text(encoding='utf8')
current_source = (ROOT/'lean/UnitCoordinateLadderParity.lean').read_text(encoding='utf8')
assert re.findall(r'^import .+$',draft_source,re.M) == re.findall(r'^import .+$',current_source,re.M)
domain_review = read(BASE+'sign-parity-domain-review.json')
assert domain_review['priorKernelCheckPassed']
whole_source = (ROOT/'lean/CompleteSignParity.lean').read_text(encoding='utf8')
assert 'inputs : Nat → Option Int' in whole_source
assert 'finishPublic' in whole_source and 'encoded_coordinate_exists' in whole_source
retained = [BASE+name for name in ['sign-parity-audit-plan.json','run_sign_parity_source.py',
    'run_sign_parity_with_os_cap.py','checkpoint_sign_parity.py','sign-parity-domain-review.json']]
retained += ['docs/GROUP_SIGN_PARITY_WORK.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(),passed=True,pureMathematicsOnly=True,
    repairId='P31-universal-sign-separation',checkedExactNames=31,theoremNames=plan['theoremNames'],
    axiomDependencies=axioms,sourceModules=plan['modules'],sourceSha256=plan['sourceSha256'],importGraph=plan['graph'],
    selectedPrerequisiteSourceSha256=plan['selectedPrerequisiteSourceSha256'],
    baselineReceiptSha256=plan['baselineReceiptSha256'],sourceChecks=records,windowsMemoryChecks=memories,
    sourceCheckEvidenceSha256=evidence,developmentEvidenceSha256=development,
    lowerCapFailureEvidence={failure_path:failure},lowerCapImportSetUnchanged=True,
    retainedEvidenceSha256={path:digest(path) for path in retained},
    oldObservationCounterexampleProved=True,generalParitySeparationProved=True,
    fullBitFoldParityProved=True,manualIntegerParityProved=True,publishedParametersDischarged=True,
    taggedZeroBranchProved=True,coordinateEncodingExistsProved=True,nonvacuousWholeCanonicalDomain=True,
    completeWrongOrNoResultEventEmpty=True,classificationCannotRejectValidObservation=True,
    classificationBadEventContainedInTagCollision=True,
    tagBudget=dict(previousComparisons=1418036,additionalComparisons=2,totalComparisons=1418038,
        perRivalHypothesis='At most 2^-256 per wrong comparison, conditional on any allowed past.',
        engineeringBits=128,arithmeticProved=True,populationLawProved=False),
    completenessDomain='Odd exact base order, canonical scalar, complete signed residues and safe stride, actual tagged public coordinate and actual full-width u=1 coordinate observation; p>2 and A+2!=0.',
    failure='Wrong-or-no-result event empty for direct correct coordinate observations; any additional two-value observation classification error is contained in a candidate-observation collision.',
    nativeHandoff=['Supply the additional u=1 observation or its two-value classification.',
        'Preserve tagged public-coordinate/infinity meaning.',
        'Count actual comparisons and keep the wrong-tag law explicit.'],
    nativeCodeChanged=False,nativeCodeExecuted=False,nativeRecoveryGuaranteeProved=False,
    freshLiteralNameQuery=True,freshCombinedSourceBuild=False,
    reservedSourceSha256=state['protectedSourceSha256'],toolchainConfigurationSha256={path:digest(path)
        for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeS1=True,completeS2=True,completeS3=True,completeR104c1=False,
    completeMathematics=False,completeGoal=False)
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',exactNames=31,
    completeS1=True,completeS2=True,completeS3=True,completeR104c1=False,completeGoal=False)))

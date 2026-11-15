"""Accept the conditional RC4 mathematical scopes, exact events and paper erratum."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
WORK = BASE+'rc4-paper-scope-source/'
REVIEW = BASE+'paper-scope-p21-p24-review.json'
TARGET = 'docs/benchmarks/paper-scope-p21-p24.json'
sys.path.insert(0, str(ROOT/'scripts'))
from check_proof_coverage import DEPENDENCIES, ALLOWED_AXIOMS


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT), path
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish','verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
plan = read(BASE+'rc4-paper-scope-audit-plan.json')
assert len(plan['theoremNames']) == len(set(plan['theoremNames'])) == 265
verify(plan['sourceSha256'])
verify(plan['baselineReceiptSha256'])
baseline = read('docs/benchmarks/rc4-host56-proofs.json')
body_identity = read('docs/benchmarks/rc4-host56-source-body-identity.json')
l2 = read('docs/benchmarks/rc4-l2-proofs.json')
assert baseline['passed'] and baseline['theorems'] == 102 and baseline['localDependencyModules'] == 222
assert baseline['populationHypothesisProved'] is False and baseline['unconditionalFailureBoundCertified'] is False
for path, expected in body_identity['proofAndDefinitionBodiesSha256'].items():
    # Imports/scheduling differ in exactly the separately recorded files.
    text = (ROOT/path).read_text(encoding='utf8')
    body = '\n'.join(line for line in text.splitlines() if not re.match(r'^\s*import\s',line))+'\n'
    assert sha256(body.encode()).hexdigest() == expected, path
verify(l2['proofSourceSha256'])
verify(l2['auditSourceSha256'])
known = set(body_identity['proofAndDefinitionBodiesSha256']) | set(l2['proofSourceSha256'])
fresh_paths = {'lean/'+module+'.lean' for module in [*plan['modules'],plan['auditModule']]}
assert set(plan['sourceSha256'])-known == fresh_paths

records, memories, evidence = {}, {}, {}
for module in [*plan['modules'],plan['auditModule']]:
    record_path = WORK+module+'.json'
    record = records[module] = read(record_path)
    assert record['exitCode'] == 0 and record['sourceStableDuringCompilation']
    assert record['sourceSha256'] == plan['sourceSha256']['lean/'+module+'.lean']
    assert record['memoryCapMiB'] == 2048 and record['explicitImportClosure']
    assert record['freshDependencyBuild'] is False
    if module != plan['auditModule']:
        assert record['diagnosticLines'] == 0
        assert not (ROOT/(WORK+module+'.log')).read_text(encoding='utf8').strip()
    needed = set()
    def include(name):
        for dependency in plan['graph'][name]:
            if dependency not in needed:
                needed.add(dependency)
                include(dependency)
    include(module)
    # Historical queue snapshots may include future unrelated audit files;
    # the actual imported dependency closure is what this source consumed.
    for dependency in needed:
        path = 'lean/'+dependency+'.lean'
        assert record['projectDependencySha256'][path] == plan['sourceSha256'][path]
    cap = 3072 if module == 'RC4PaperMixture' else 6144
    memory_path = WORK+module+'-windows-memory-'+str(cap)+'.json'
    memory = memories[module] = read(memory_path)
    assert memory['exitCode'] == 0 and memory['windowsJobMemoryCapMiB'] == cap
    assert memory['peakJobMemoryMiB'] < cap+4
    for path in [record_path, WORK+module+'.log', memory_path]:
        evidence[path] = digest(path)
log = (ROOT/(WORK+plan['auditModule']+'.log')).read_text(encoding='utf8')
found = DEPENDENCIES.findall(log)
assert [name for name,_ in found] == plan['theoremNames']
assert not DEPENDENCIES.sub('',log).strip()
axioms = {}
for name, raw in found:
    used = {part.strip() for part in raw.split(',') if part.strip()}
    assert used <= ALLOWED_AXIOMS, (name,used)
    axioms[name] = sorted(used)

review = read(REVIEW)
assert review['mathematicalScopeReviewCompleted'] and review['pureMathematicsOnly']
assert review['paperIds'] == ['P21','P22','P23','P24']
assert len(review['resultBundles']) == review['resultBundleCount'] == 20
assert len({row['id'] for row in review['resultBundles']}) == 20
mapped = set()
for bundle in review['resultBundles']:
    assert bundle['paperId'] in review['paperIds']
    assert all(bundle[key] for key in ['primaryLocation','claim','domain','law','boundary'])
    assert [d['name'] for d in bundle['exactDeclarations']] == bundle['theoremNames']
    for declaration in bundle['exactDeclarations']:
        assert declaration['name'] in axioms
        assert declaration['sourceSha256'] == plan['sourceSha256'][declaration['source']]
        block = declaration['exactDeclarationBlock']
        source = (ROOT/declaration['source']).read_text(encoding='utf8')
        assert block in source
        assert source[:source.index(block)].count('\n')+1 == declaration['line']
        assert sha256(block.encode()).hexdigest() == declaration['declarationBlockSha256']
    mapped.update(bundle['theoremNames'])
assert len(mapped) == 59
assert review['confirmedErrata'] == ['P22-E1']
assert not review['populationHypothesisProved'] and not review['unconditionalTotalRecoveryProved']
assert review['totalFailure']['event'] == 'finish != some cookie'
assert review['totalFailure']['calibrationRejection'] == '2^-130'
assert review['totalFailure']['attackWrongOrMissingMargin'] == '2^-129'
assert review['totalFailure']['validationRejectionBound'] is None
assert review['totalFailure']['independentByteOrRivalScoresRequired'] is False
arithmetic = read(BASE+'rc4-scope-cached-arithmetic.json')
assert arithmetic == runpy.run_path(str(ROOT/(BASE+'check_rc4_scope_cached_arithmetic.py')))['calculate']()
assert arithmetic['passed'] and arithmetic['newQueries'] == 0 and arithmetic['certifiedMargins'] == 30
assert not arithmetic['hostOrCipherCodeImported'] and not arithmetic['populationHypothesisProved']
repair = read(BASE+'rc4-paper-scope-repair.json')
assert repair['repairId'] == 'P22-E1' and repair['additionalFocusedHours'] == [0.25,0.5]
primary = read(BASE+'rc4-primary-mixture-review.json')
assert primary['visuallyReviewedPdfPagesOneBased'] == [16]
assert primary['renderAndReviewCopyRemoved'] and not (ROOT/'tmp/pdfs/rc4-scope-primary-review').exists()

scope_pins = {}
paper_text = (ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
for paper in review['paperIds']:
    scope, = re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)',paper_text,re.M|re.S)
    scope_pins[paper] = sha256(scope.encode()).hexdigest()
retained = [REVIEW, BASE+'rc4-paper-scope-audit-plan.json', BASE+'rc4-primary-mixture-review.json',
    BASE+'rc4-development-artifact-map-hashes.json',
    BASE+'rc4-paper-scope-repair.json', BASE+'rc4-scope-cached-arithmetic.json',
    BASE+'check_rc4_scope_cached_arithmetic.py', BASE+'prepare_rc4_paper_scope_review.py',
    BASE+'run_rc4_paper_scope_source.py', BASE+'run_rc4_paper_scope_with_os_cap.py',
    BASE+'checkpoint_paper_scope_p21_p24.py', 'docs/RC4_PAPER_SCOPE_WORK.md']
development = {path.relative_to(ROOT).as_posix():digest(path.relative_to(ROOT).as_posix())
    for path in sorted((ROOT/(BASE+'rc4-paper-scope-development')).iterdir()) if path.is_file() and not path.name.endswith('.setup.json')}
removed_maps = read(BASE+'rc4-development-artifact-map-hashes.json')
assert removed_maps['removed'] and len(removed_maps['sha256']) == 8
assert all(not (ROOT/path).exists() for path in removed_maps['sha256'])
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    paperIds=review['paperIds'], primaryVersions=review['primaryVersions'], resultBundleCount=20,
    mappedExactEndpointCount=59, resultBundles=[dict(**row,mathematicalScopeAccepted=True) for row in review['resultBundles']],
    theoremNames=plan['theoremNames'], checkedExactNames=265, axiomDependencies=axioms,
    refreshedSourceModules=plan['modules'], sourceSha256=plan['sourceSha256'], importGraph=plan['graph'],
    sourceCheckEvidenceSha256=evidence, sourceChecks=records, windowsMemoryChecks=memories,
    baselineReceiptSha256=plan['baselineReceiptSha256'], baselineProofBodyIdentityRechecked=True,
    reusedBaselineModuleCount=222, revisedConfigurationFreshnessChecked=False,
    developmentEvidenceSha256=development, retainedEvidenceSha256={path:digest(path) for path in retained},
    removedRedundantArtifactMapMetadata=removed_maps,
    cachedDataSha256=arithmetic['dataSha256'], scopeTextSha256=scope_pins,
    totalFailure=review['totalFailure'], populationHypothesis=review['populationHypothesis'],
    populationHypothesisProved=False, unconditionalTotalRecoveryProved=False,
    confirmedErrata=['P22-E1'], correctedPaperMixtureProved=True, cachedArithmeticVerified=True,
    newQueries=0, nativeCodeChanged=False, nativeCodeExecuted=False,
    fullPapersImplementedOrProved=False, freshLiteralNameQuery=True, freshCombinedSourceBuild=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    toolchainConfigurationSha256={path:digest(path) for path in ['lean/lean-toolchain','lean/lakefile.toml','lean/lake-manifest.json']},
    completeR1=True, completeR2=True, completeR3=True, completeR104b5=True,
    completeR104b=False, completeA6e2=False, completeMathematics=False, completeGoal=False,
    nextExecutionTask='R10.4b.6', nextExecutionRound='R10.4b',
    sourceCheckpointCommit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip())
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
else:
    saved = read(TARGET)
    for key in ['recordedAtUtc','sourceCheckpointCommit']:
        receipt[key] = saved[key]
    assert saved == receipt
print(json.dumps(dict(passed=True,verified=mode=='verify',papers=4,bundles=20,exactNames=265,
    completeR104b5=True,populationHypothesisProved=False,completeGoal=False)))

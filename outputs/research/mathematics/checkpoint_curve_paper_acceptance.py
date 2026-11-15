"""Join checked curve-paper mathematics and all three actual parity repairs."""
from datetime import datetime, UTC
from hashlib import sha256
import copy
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = 'docs/benchmarks/paper-scope-p28-p30a.json'
sys.path.insert(0, str(ROOT/'scripts'))
from check_proof_coverage import ALLOWED_AXIOMS, THEOREM, NAMESPACE, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


def verify(pins):
    for path, expected in pins.items():
        assert (ROOT/path).resolve().is_relative_to(ROOT)
        assert digest(path) == expected, path


mode = sys.argv[1]
assert mode in ('finish', 'verify')
state = read(BASE+'controller-wip.json')
assert state['liveOwnedProcess'] is None
verify(state['protectedSourceSha256'])
components = [
    'docs/benchmarks/curve-paper-scope-audit-checkpoint.json',
    'docs/benchmarks/projective-parity-proofs.json',
    'docs/benchmarks/frobenius-factor-count-proofs.json',
    'docs/benchmarks/guarded-fiber-factor-parity-proofs.json',
]
receipts = {path: read(path) for path in components}
known_sources, axioms, name_receipts = {}, {}, {}
for path, receipt in receipts.items():
    assert receipt['passed'] and not receipt['completeGoal']
    assert receipt['reservedSourceSha256'] == state['protectedSourceSha256']
    verify(receipt['sourceSha256'])
    for source, expected in receipt['sourceSha256'].items():
        assert source not in known_sources or known_sources[source] == expected
        known_sources[source] = expected
    for name, used in receipt['axiomDependencies'].items():
        assert set(used) <= ALLOWED_AXIOMS
        assert name not in axioms or axioms[name] == used
        axioms[name] = used
        name_receipts.setdefault(name, []).append(path)
base = receipts[components[0]]
assert base['checkedExactNames'] == 412 and base['completeScopeSourceNameAudit']
assert receipts[components[1]]['completeR1_1']
assert receipts[components[2]]['completeR1_2']
assert receipts[components[3]]['completeR1_3'] and receipts[components[3]]['completeP29R1']
rows = copy.deepcopy(base['resultBundles'])
extra = [
    'Cryptopals.FiniteFieldScalingSign.multiplication_sign_legendre',
    'Cryptopals.ProjectiveMatrixAction.source_power_image',
    'Cryptopals.ProjectiveDeterminantSign.determinant_legendre',
    'Cryptopals.ProjectiveCycleParity.equivariant_cycle_legendre',
    'Cryptopals.IrreducibleFrobeniusOrbit.roots_one_orbit',
    'Cryptopals.PermutationOrbitCount.orbit_card',
    'Cryptopals.FrobeniusFactorCount.factor_count',
    *receipts[components[3]]['theoremNames'],
]
assert len(set(extra)) == 11 and not set(extra).intersection(base['theoremNames'])
stop = re.compile(r'^(?:(?:private|protected|public|noncomputable)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b|^omit\b', re.M)


def declaration(name):
    module = name.split('.')[1]
    path = 'lean/'+module+'.lean'
    raw = (ROOT/path).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespace, = NAMESPACE.findall(masked)
    match, = [m for m in THEOREM.finditer(masked) if namespace+'.'+m.group(1) == name]
    following = stop.search(masked, match.end())
    block = raw[match.start():following.start() if following else len(raw)].rstrip()
    return dict(name=name, source=path, sourceSha256=known_sources[path],
        line=raw.count('\n', 0, match.start())+1, exactDeclarationBlock=block,
        declarationBlockSha256=sha256(block.encode()).hexdigest())


by_id = {row['id']: row for row in rows}
parity = by_id['P29-02']
parity['claim'] += ' The actual unit-checked eta fiber also satisfies (-1)^s=Legendre_ell(p), where s counts every complete irreducible factor, including linear factors.'
parity['domain'] += ' Parity uses the derived separable actual fiber on the explicit whole-quotient unit-check domain; no supplied correspondence, count, determinant or equivariance remains.'
parity['boundary'] = 'Exceptional or repeated fibers are not silently admitted. All matrix types and fixed points are covered by the universal core; a failed whole-fiber guard defers to the exact complete counter.'
parity['theoremNames'] = sorted(parity['theoremNames']+extra)
parity['exactDeclarations'] += [declaration(name) for name in extra]
parity['exactDeclarations'].sort(key=lambda d: d['name'])
for row in rows:
    row['mathematicalScopeAccepted'] = True
    row['modules'] = sorted(set(row['modules']) | {d['source'][5:-5] for d in row['exactDeclarations']})
    assert row['theoremNames'] == [d['name'] for d in row['exactDeclarations']]
    for d in row['exactDeclarations']:
        name, path = d['name'], d['source']
        raw = (ROOT/path).read_text(encoding='utf8')
        block = d['exactDeclarationBlock']
        assert digest(path) == d['sourceSha256'] and block in raw
        assert raw[:raw.index(block)].count('\n')+1 == d['line']
        assert sha256(block.encode()).hexdigest() == d['declarationBlockSha256']
        assert name in axioms
        d['axiomDependencies'] = axioms[name]
        d['checkedByReceipts'] = name_receipts[name]
expected = {f'{paper}-{i:02}' for paper, count in [('P28', 7), ('P29', 7), ('P30', 8), ('P30a', 4)] for i in range(1, count+1)}
assert len(rows) == 26 and set(by_id) == expected
names = sorted({name for row in rows for name in row['theoremNames']})
assert len(names) == 423
roots = sorted({module for row in rows for module in row['modules']})
sources, graph = {}, {}


def visit(module):
    if module in graph:
        return
    path = 'lean/'+module.replace('.', '/')+'.lean'
    assert path not in state['protectedSourceSha256']
    assert digest(path) == known_sources[path]
    sources[path] = known_sources[path]
    code = without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b', code), path
    graph[module] = [m for m in re.findall(r'^(?:public )?import ([\w.]+)', code, re.M)
        if (ROOT/('lean/'+m.replace('.', '/')+'.lean')).is_file()]
    for child in graph[module]:
        visit(child)


for module in roots:
    visit(module)
review = read(BASE+'paper-scope-p28-p30a-review.json')
primary = review['primaryReview']
literature = review['literatureComparison']
assert digest(literature) == review['literatureComparisonSha256']
assert digest(primary) == base['retainedEvidenceSha256'][primary]
assert read(primary)['temporaryPrimaryAndRenderedEvidenceRemoved']
eta_checks = {
    'leastExponent': 'Cryptopals.SEAEtaParameters.source_s_minimal',
    'bothCongruences': 'Cryptopals.SEAEtaNewmanConditions.source_signed_newman_sums',
    'fullGamma0': 'Cryptopals.SEAEtaSourceModularity.source_quotient_gamma0',
    'precision': 'Cryptopals.SEAEtaFiniteGeneratorBridge.finite_extracted_eq_complete',
    'signedSixth': 'Cryptopals.SEAEtaCanonicalRegularTarget59.actual_signed_sixth',
    'actualQuotient': 'Cryptopals.SEAVeluGenericActualTargetCurve.actual_velu_curve_eq_root_sum_target',
    'actualKernel': 'Cryptopals.SEAFieldActualKernelRecovery59.host_recovers_actual_cyclic_kernel',
    'bothMathematicalHosts': 'Cryptopals.SEAEtaGeneratorResults.complete_host_agreement',
}
assert set(eta_checks.values()) <= set(names)
cost_checks = {
    'classicalOriginal': 'Cryptopals.SchoofOriginalComplexity.order_and_work',
    'classicalDegree': 'Cryptopals.SchoofOriginalComplexity.degree_exact',
    'seaOriginal': 'Cryptopals.SEAOriginalComplexity.order_and_work',
    'seaDegree': 'Cryptopals.SEAOriginalComplexity.degree_exact',
    'seaDefaultCanonical': 'Cryptopals.SEAComplexityFamilies.canonical_default_order_and_asymptotic',
    'seaSuppliedCanonical': 'Cryptopals.SEAComplexityFamilies.canonical_supplied_order_and_asymptotic',
}
assert set(cost_checks.values()) <= set(names)
paper_text = (ROOT/'docs/RESEARCH_PAPERS.md').read_text(encoding='utf8')
scope_pins = {}
for paper in ['P28', 'P29', 'P30', 'P30a']:
    scope, = re.findall(r'^### '+paper+r' [^\n]*\n.*?(?=^### |^## |\Z)', paper_text, re.M|re.S)
    scope_pins[paper] = sha256(scope.encode()).hexdigest()
retained = [primary, literature, BASE+'checkpoint_curve_paper_acceptance.py', 'docs/CURVE_PAPER_ACCEPTANCE.md']
receipt = dict(recordedAtUtc=datetime.now(UTC).isoformat(), passed=True, pureMathematicsOnly=True,
    paperIds=['P28', 'P29', 'P30', 'P30a'], resultBundleCount=26, resultBundles=rows,
    mappedExactEndpointCount=423, theoremNames=names, axiomDependencies={n: axioms[n] for n in names},
    sourceSha256=sources, importGraph=graph, rootModules=roots,
    componentReceipts={p: digest(p) for p in components}, scopeTextSha256=scope_pins,
    retainedEvidenceSha256={p: digest(p) for p in retained}, etaObligationEndpoints=eta_checks,
    costObligationEndpoints=cost_checks, supportedMajorantDegrees=dict(classicalRadius=14,
        classicalBoundedCanonical=14, seaRadius=29, seaBoundedDefaultCanonical=58,
        seaSuppliedCanonical='29*d under the explicit growth hypotheses'),
    completedRequiredRepairs=['P29-R1.1', 'P29-R1.2', 'P29-R1.3'], requiredMathematicalRepairs=[],
    actualGuardedFactorCountParity=True, wrongOrNoResultOnAdmittedPrimeSmoothDomain='Empty; deterministic exact completion on the stated admission/observation domain.',
    tighterLiteratureComplexityClaimed=False, universalNativeRecoveryGuaranteeProved=False,
    freshLiteralNameQuery=False, freshComponentNameQueryCounts=[45, 11, 4],
    reusedOriginalMappedExactNames=412, additionalMappedExactNames=11,
    freshCombinedSourceBuild=False, publishedCombinedBaseline=8691,
    completeO1=True, completeO2=True, completeO3=True, completeR104c2=True, completeR104c=False,
    nativeCodeChanged=False, nativeCodeExecuted=False,
    reservedSourceSha256=state['protectedSourceSha256'],
    toolchainConfigurationSha256={p: digest(p) for p in ['lean/lean-toolchain', 'lean/lakefile.toml', 'lean/lake-manifest.json']},
    completeMathematics=False, completeGoal=False, nextExecutionTask='R10.4c.3')
if mode == 'finish':
    (ROOT/TARGET).write_text(json.dumps(receipt, ensure_ascii=False, indent=2)+'\n', encoding='utf8')
else:
    saved = read(TARGET)
    receipt['recordedAtUtc'] = saved['recordedAtUtc']
    assert receipt == saved
print(json.dumps(dict(passed=True, verified=mode=='verify', papers=4, bundles=26,
    mappedExactNames=423, sources=len(sources), completeR104c2=True, nextTask='R10.4c.3', completeGoal=False)))

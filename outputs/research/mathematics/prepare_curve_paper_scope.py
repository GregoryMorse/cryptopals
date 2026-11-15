"""Prepare the explicit four-paper result matrix; acceptance is a separate step."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
sys.path.insert(0, str(ROOT/'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


rows = []


def row(paper, location, claim, domain, modules, *, boundary='', cost=''):
    number = 1+sum(item['paperId'] == paper for item in rows)
    rows.append(dict(id=f'{paper}-{number:02}', paperId=paper,
        primaryLocations=[location], claim=claim, domain=domain,
        law='Deterministic on the stated domain. Admission and actual primality are separate premises.',
        modules=modules.split(), boundary=boundary or
        'Every source guard and theorem premise is retained; no compiler/runtime interpretation is inferred.',
        costUnits=cost or 'Correctness identities; complete original-input arithmetic prices are mapped separately.'))


row('P28', '1985 section 2, division-polynomial definitions and recurrences',
    'The two manual division-polynomial recurrences denote the actual curve division polynomial; memoization preserves the same residue computation.',
    'Positive odd index, prime field p>3 where required; canonical array and half-unit guards remain explicit.',
    'SchoofDivisionSource SchoofDivisionFree SchoofMemoizedResidue59')
row('P28', '1985 section 2, torsion and Frobenius characteristic equation',
    'Prime-to-characteristic division roots give the full torsion, and actual Frobenius satisfies its characteristic equation and Hasse bound.',
    'Smooth short curve, actual finite base field and algebraic extension; torsion index is nonzero in the field.',
    'SchoofGeneralTorsion SchoofGeneralFrobenius SchoofTraceReduction')
row('P28', '1985 section 3, exceptional branches of trace recovery',
    'The computed odd-torsion scan, zero-norm factor/sign splits and recursive retry return the true residue with a finite decreasing measure.',
    'Canonical squarefree components and actual generated root coverage, odd auxiliary prime distinct from the field characteristic.',
    'SchoofOddSourceRetry SchoofRetryController SchoofGeneratedRetry',
    boundary='The implementation uses checked component splitting for nonunits; it does not silently invert a zero divisor or drop a signed child.')
row('P28', '1985 section 3, complete per-auxiliary computation',
    'The complete computed residue has no supplied successful scan, trace, torsion point or geometry callback.',
    'Prime field p>3, smooth curve and an admitted actual Auxiliary p; the extension is closed internally at the final count.',
    'SchoofPrimeResidue SchoofGeneralSource')
row('P28', '1985 section 3, enough auxiliary primes',
    'Manual bounded trial-prime search constructs a distinct coprime auxiliary prefix whose product strictly exceeds twice the actual stopping bound.',
    'Actual prime modulus; the bounded prime search uses the proved existence theorem, not a probable-prime or density hypothesis.',
    'SchoofPrimeSearch SchoofAuxiliaryPrefix')
row('P28', '1985 section 3, CRT and Hasse reconstruction',
    'Manual inverses and centered CRT recover the unique bounded trace and hence the actual point-group cardinality.',
    'Complete true residue collection, positive pairwise-coprime moduli and strict width; actual Hasse interval.',
    'SchoofSourceCRT SchoofAutomaticSource')
row('P28', '1985 section 3, full deterministic count versus its published complexity',
    'Actual original signed and canonical reports have proved cardinality and complete finite/asymptotic prices, including rejection and abandoned work.',
    'Cardinality requires actual prime field, admission acceptance, sampler shape and stated host domain; cost covers every outcome.',
    'CurveOriginalSignedInputs SchoofOriginalComplexity SchoofComplexityFamilies',
    cost='Complete work+retained has degree 14 in the declared original radius; bounded canonical settings give degree 14 in field bit width.',
    boundary='This conservative source majorant does not assert the sharper paper exponent. The separate complex-multiplication square-root application is outside the selected point-counting subset.')

row('P29', '1995 Theorem 2.1 and section 5',
    'The actual characteristic/Hasse equation and full classical source counter supply the torsion-counting foundation.',
    'Prime characteristic greater than three and smooth short curve; no assumed endomorphism ring.',
    'SchoofGeneralFrobenius SchoofAutomaticSource',
    boundary='Sections 2-3 group-search background is mapped in P25/P26. Section 4 known-endomorphism-ring/Cornacchia counting and small-characteristic variants are separate algorithms.')
row('P29', '1995 section 6, Propositions 6.1-6.3',
    'Actual Frobenius trace/determinant and projective-line action yield the companion-order candidate restriction without losing either trace sign.',
    'Full torsion coordinates and actual matrix; root-orbit/injectivity or checked whole-fiber unit conditions are supplied by the subsequent guarded construction.',
    'SEAPrimeActualTrace SEAAtkinCandidateScan SEAAtkinTraceSign59 SEAAtkinFiberToTrace',
    boundary='The paper ordinary/nonspecial factorization statements are not asserted at exceptional fibers. The guarded replacement proves candidate retention directly and exact fallback covers deferral.')
row('P29', '1995 section 6, factor degrees and candidate computation',
    'The computed cached degree/order scan and finite prime-divisor checks retain the original curve trace under the actual whole-fiber unit guard.',
    'Auxiliary prime ell>2, ell+1<p, nonzero source coefficients, actual accepted generated degree observation and full polynomial unit witness.',
    'SEAAtkinDegreeController SEAUnitGuardedAtkin59 SEAOriginalAtkinTrace59',
    boundary='Neither an ordinary flag nor a supplied factor-degree integer alone establishes a sound observation.')
row('P29', '1995 sections 7-8, including Theorem 8.3',
    'The actual cyclic quotient and source ODE/logarithm recurrences recover every retained coefficient of the genuine kernel polynomial.',
    'Odd exact cyclic order 2d+1, d>0, smooth curve, invariant differential normalization, and every required small integer nonzero.',
    'SEAFieldActualKernelRecovery59 SEAElkiesKernelSeriesCorrectness SEAElkiesOdeManualSeries',
    boundary='The checked recurrence/logarithmic consequence is the algorithmic specialization of Theorem 8.3. It is not a claim to formalize the paper entire complex-zeta exposition or to identify an arbitrary proposed target.')
row('P29', '1995 section 7, eigenvalue and trace reconstruction',
    'Every accepted generated-root signed retry computes the actual eigenvalue trace; complete first-return loops reject precisely the failed branch guards.',
    'Actual selected eta root, prime large-characteristic domain, source coefficient guards and checked regular branch; no supplied kernel or successful eigenvalue.',
    'SEARegularRootLoop59 SEARegularRetry59')
row('P29', '1995 section 6 candidate combinations, implementation completion',
    'Balanced signed CRT matching preserves all collisions and the true trace; additional point filtering and singleton centering are sound.',
    'True retained observations and actual group points; coprimality and composite inverse requirements follow from the selected prime prefix.',
    'SEAControllerCompleteMatching59 SEAControllerResolve59',
    boundary='Group annihilation need not uniquely identify cardinality from a low-order point. Ambiguity and aborted matching yield deferral, not a guessed trace.')
row('P29', '1995 sections 5-8, complete guarded controller extension',
    'Refinement preserves moduli and candidates, reaches exact singleton CRT, and the computed first-return schedule always recovers actual cardinality.',
    'Prime smooth input and nonnegative finite matching budget; arbitrary generation settings, both coefficient layouts/backends, even empty point scans.',
    'SEAControllerRefinement59 SEAFastCount59 SEAFastNativeCount59 SEAFastReliability59',
    cost='Finite scan/refinement schedule; full arithmetic prices are in the complete original-entry rows.',
    boundary='The whole wrong-or-no-result event is empty on this domain, so its measure is zero for any distribution of valid choices. This does not prove admission probability for arbitrary integers.')

row('P30', '1997 sections 3-4, modular functions and modular-equation construction',
    'The computed finite Newton polynomial is the complete analytic eta-conjugate norm, with its exact j convention and all repeated values.',
    'Prime level, actual selected exponent, complete sufficient precision, and the precise analytic eta normalization.',
    'SEAEtaAnalyticNorm SEAEtaGeneratedRelation59',
    boundary='The source convention is G_ell(f(q),j(q^ell))=0. An equality with a copied coefficient table alone would not establish these semantics.')
row('P30', '1997 section 3, X0(ell), cyclic kernels and singular j models',
    'The analytic norm is indexed by all actual elliptic cyclic kernels, retaining isogeny multiplicity instead of replacing a multiset by distinct roots.',
    'Complex prime torsion, actual analytic curve uniformization and the marked period/basis convention in the proved equivalences.',
    'SEAComplexEllipticKernelComplete SEAComplexEllipticEtaNorm SEAComplexMarkedBasisStabilizer',
    boundary='Coincident CM or ramified values remain repeated factors; an injective distinct-root assertion is not substituted.')
row('P30', '1997 sections 3-4, integral identities and reduction',
    'The integral/localized norm specializes by genuine ring maps and transfers cleared analytic identities to every accepted extension-field root.',
    'Coefficient ring Z[1/(ell+1)!], prime specialization ell+1<p, exact eta-fiber root and explicit rational-expression inverse guards.',
    'SEAEtaIntegralNorm59 SEAEtaLocalizedNorm59 SEAEtaGuardedTransfer59',
    boundary='There is no ring map Q to a positive-characteristic field in this argument. Analytic specialization and finite-field unit guards are distinct proof steps.')
row('P30', '1997 section 3, normalized cyclic isogenies; supporting Velu formulas',
    'The genuine odd cyclic-kernel rational sums define the quotient target and its normalized invariant differential.',
    'Smooth source, actual finite cyclic kernel and the source root-sum/characteristic hypotheses of the exact endpoints.',
    'SEAVeluGenericActualTargetCurve SEAElkiesVeluInvariantDifferentialActual',
    boundary='The selected formulas are checked against P29/P30 and their algebraic proofs. The original 1971 Velu issue was not freshly available; no full-text audit of that issue is claimed.')
row('P30', '1997 section 3, target coefficients and signed normalization',
    'Differentiating the actual relation gives regular fourth and signed sixth targets, including zero j-partial, then the accepted compiled kernel is genuinely cyclic.',
    'Source E4/E6 and weighted g-partial branch guards; actual localized eta root; target E4, target j and preferred-square-root assumptions are absent.',
    'SEAEtaRegularFourthAnalytic59 SEAEtaCanonicalRegularTarget59 SEARegularCyclicKernel59 SEARegularOriginalKernel59',
    boundary='Source special-j, a failed denominator, or failed unit guard defers. Full counting does not assume every fast root is supported.')
row('P30', '1997 section 3 equation (69), compared with Schoof 1995 Theorem 8.3',
    'Actual manual ODE prefixes, normalized quotient and kernel extraction have their stated coefficient semantics and finite unit requirements.',
    'Correct source/target, complete required precision and all reached recurrence denominators nonzero.',
    'SEAElkiesOdeManualSeries SEAFieldActualKernelRecovery59',
    boundary='Elkies inverse-x recursion and Schoof invariant-parameter recursion are different schedules. The implemented source receives the proved price of its own schedule, not the other recursion faster cost.')
row('P30', '1997 section 3, finite-field cyclic fibers and Frobenius',
    'The accepted whole-fiber kernel construction, actual torsion matrix and sign-stable Atkin transfer relate generated observations to the original cardinality trace.',
    'Full fiber unit witness, prime auxiliary/characteristic exclusion and genuine original-curve transport; rejected fibers use exact fallback.',
    'SEAAllAcceptedKernelProduct59 SEAAllAcceptedKernelBijection59 SEAPrimeActualTrace SEAUnitGuardedAtkin59',
    boundary='Abstract reindexing alone does not supply a finite-field eta value law. The guarded transfer and whole-fiber checks are mandatory consumers.')
row('P30', '1997 sections 1 and 3, performance assumptions',
    'Both actual original-entry reports have complete prices for every policy/layout/kernel route and all discarded fast/exact work.',
    'The full original radius includes effective matching allowance, raw signed width, verification, admission rounds and cap; cardinality retains supported-input/admission premises.',
    'CurveOriginalFinitePrices CurveCanonicalSeaPrices SEAOriginalComplexity SEAComplexityFamilies',
    cost='Degree 29 in full radius; degree 58 in canonical field width with default matching and bounded settings; supplied-limit degree 29*d needs explicit growth bounds.',
    boundary='No uniform useful-prime supply, fast-convolution model, free precomputation or tighter whole-source exponent is inferred. The seven-row primary comparison remains explicit.')

row('P30a', 'Savitt Theorem 1.1, selected weight-zero eta quotient',
    'The least positive source s is selected correctly; weight zero and both opposite signed congruences modulo 24 hold, and the level factor is a rational square.',
    'Positive level and exact source exponents 2s,-2s; source_s_minimal keeps its exact divisibility premise.',
    'SEAEtaParameters SEAEtaNewmanConditions')
row('P30a', 'Savitt sections 2-4, source-specific multiplier specialization',
    'The eta-squared multiplier is a genuine finite character and its selected power factors through each possible gcd(12,ell-1) modulus.',
    'Actual SL2(Z) matrices and selected source power; finite character laws, S/T values and source congruence are proved.',
    'SEAEtaMultiplierSquare SEAEtaCharacterRatio SEAEtaCongruenceBridge SEAEtaSourceModularity',
    boundary='This equivalent source-specific proof does not claim Savitt general Theorem 1.3 or infer Gamma0 invariance from only two unipotent generators.')
row('P30a', 'Savitt Theorem 1.1 and Remark 1.2, selected trace/cusp consequence',
    'Full Gamma0 invariance, prime coset classification, exact trace identity and a source-specific cusp pole bound justify finite polynomial extraction.',
    'Prime level for the ell+1 cosets; actual analytic Euler coefficient streams, holomorphicity and the proved upper pole bound.',
    'SEAEtaPrimeCosets SEAEtaCosetTraceBridge SEAEtaCuspGrowth SEAEtaPolynomialIdentity',
    boundary='An upper pole bound is sufficient; a nonzero leading coefficient is not assumed. Savitt general cusp formula is not needed by this direct source proof.')
row('P30a', 'Selected eta quotient: finite generator and norm consequence',
    'Actual finite arrays and all final low-first returned rows compute the same norm, with exact precision, denominator rejection, exponent indexing and complete work.',
    'Original signed level/verification/modulus arguments, checked denominator units; native representability uses the explicit NativeDomain.',
    'SEAEtaFiniteGeneratorBridge SEAEtaFiniteHostLoop SEAEtaGeneratorResults SEAEtaGeneratorWork',
    boundary='Both Newton recovery orders and integer/modular layouts are covered. Validation and normalization are charged once; physical allocation and host compiler behavior are separate.')


components = [
    'docs/benchmarks/mathematics-first-proofs.json',
    'docs/benchmarks/curve-order59-clean-build.json',
    'docs/benchmarks/curve-counter-parameters-source-checkpoint.json',
    'docs/benchmarks/curve-arithmetic-model-source-checkpoint.json',
    'docs/benchmarks/schoof-complexity-source-checkpoint.json',
    'docs/benchmarks/sea-complexity-source-checkpoint.json',
]
source_candidates, checked_names = {}, {}
for path in components:
    receipt = read(path)
    assert receipt['passed']
    for name,axioms in receipt.get('axiomDependencies',{}).items():
        checked_names.setdefault(name,[]).append(dict(receipt=path,axioms=axioms))
    for key in ['sourceSha256', 'prerequisiteSourceSha256']:
        for source, expected in receipt.get(key, {}).items():
            source_candidates.setdefault(source, set()).add(expected)

sources, refresh = {}, set()


def pin(module):
    path = 'lean/'+module.replace('.','/')+'.lean'
    actual = digest(path)
    sources[path] = actual
    if actual not in source_candidates.get(path, set()):
        refresh.add(module)
    return path

declarations, graph, roots = {}, {}, sorted({m for row in rows for m in row['modules']})
stop = re.compile(r'^(?:(?:private|protected|public|noncomputable)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b|^omit\b', re.M)
for module in roots:
    path = 'lean/'+module+'.lean'
    assert (ROOT/path).exists(), path
    pin(module)
    raw = (ROOT/path).read_text(encoding='utf8'); masked = without_comments(raw)
    namespaces = NAMESPACE.findall(masked)
    assert namespaces == ['Cryptopals.'+module], (module, namespaces)
    found = []
    for match in THEOREM.finditer(masked):
        name = namespaces[0]+'.'+match.group(1); found.append(name)
        following = stop.search(masked, match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        declarations[name] = dict(name=name, source=path, sourceSha256=sources[path],
            line=raw.count('\n',0,match.start())+1, exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest())
    assert found, module
    for item in rows:
        if module in item['modules']:
            item.setdefault('theoremNames', []).extend(found)

state = read(BASE+'controller-wip.json')
protected = state['protectedSourceSha256']
assert state['liveOwnedProcess'] is None
for path, expected in protected.items():
    assert digest(path) == expected


def visit(module):
    if module in graph:
        return
    path = pin(module)
    assert path not in protected, path
    text = without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',text), path
    graph[module] = [name for name in re.findall(r'^(?:public )?import ([\w.]+)', text, re.M)
        if (ROOT/('lean/'+name.replace('.','/')+'.lean')).is_file()]
    for child in graph[module]:
        visit(child)


for module in roots:
    visit(module)
names = sorted(declarations)
order = []


def sort(module):
    for child in graph[module]:
        if child not in order:
            sort(child)
    if module not in order:
        order.append(module)


for module in roots:
    sort(module)
refresh_order = [module for module in order if module in refresh]
selected = {'lean/'+module.replace('.','/')+'.lean':digest('lean/'+module.replace('.','/')+'.lean') for module in sorted(graph)}
for item in rows:
    item['theoremNames'] = sorted(set(item['theoremNames']))
    item['exactDeclarations'] = [declarations[name] for name in item['theoremNames']]
review = dict(pureMathematicsOnly=True, paperIds=['P28','P29','P30','P30a'],
    resultBundleCount=len(rows), resultBundles=rows, theoremNames=names,
    mappedExactEndpointCount=len(names), rootModules=roots, importGraph=graph,
    selectedSourceSha256=selected, componentReceipts={p:digest(p) for p in components},
    literatureComparison=BASE+'sea-faster-claims.json',
    literatureComparisonSha256=digest(BASE+'sea-faster-claims.json'),
    primaryReview=BASE+'curve-primary-formula-review.json',
    requiredMathematicalRepairs=['P29-R1'],
    mathematicalReviewCompleted=False, completeR104c2=False, completeGoal=False)
(ROOT/(BASE+'paper-scope-p28-p30a-review.json')).write_text(json.dumps(review,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
audit = 'AuditCurvePaperScope'
(ROOT/('lean/'+audit+'.lean')).write_text('\n'.join(['import '+m for m in roots]+['']+
    ['#print axioms '+name for name in names])+'\n',encoding='utf8')
plan = dict(modules=refresh_order, auditModule=audit, rootModules=roots, theoremNames=names,
    order=order+[audit],
    graph={**graph,audit:roots}, sourceSha256={**selected,'lean/'+audit+'.lean':digest('lean/'+audit+'.lean')},
    baselineReceiptSha256={p:digest(p) for p in components},
    selectedPrerequisiteSourceSha256={p:h for p,h in selected.items()
        if p.removeprefix('lean/').removesuffix('.lean').replace('/','.') not in refresh})
(ROOT/(BASE+'curve-paper-name-audit-plan.json')).write_text(json.dumps(plan,indent=2)+'\n',encoding='utf8')
seen, batches = set(names).intersection(checked_names), []
plan['reusedNameEvidence'] = {n:checked_names[n] for n in sorted(seen)}
for index,paper in enumerate(review['paperIds'],1):
    batch_names = sorted({n for row in rows if row['paperId'] == paper for n in row['theoremNames']}-seen)
    seen.update(batch_names)
    batch_roots = sorted({declarations[n]['source'].removeprefix('lean/').removesuffix('.lean') for n in batch_names})
    module = audit+str(index)
    path = 'lean/'+module+'.lean'
    (ROOT/path).write_text('\n'.join(['import '+m for m in batch_roots]+['']+
        ['#print axioms '+n for n in batch_names])+'\n',encoding='utf8')
    plan['graph'][module] = batch_roots
    plan['sourceSha256'][path] = digest(path)
    plan['order'].append(module)
    batches.append(dict(module=module,paper=paper,theoremNames=batch_names,rootModules=batch_roots))
assert seen == set(names)
plan['auditModules'] = [batch['module'] for batch in batches]
plan['queryBatches'] = batches
(ROOT/(BASE+'curve-paper-name-audit-plan.json')).write_text(json.dumps(plan,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(papers=4,bundles=len(rows),exactNames=len(names),roots=len(roots),
    selectedSources=len(selected),refreshModules=refresh_order,queryBatches=[len(b['theoremNames']) for b in batches],queryPrepared=True,accepted=False)))

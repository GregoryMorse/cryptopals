"""Record the reviewed P25/P26/P27/P31 mathematical result matrix only."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = BASE+'paper-scope-p25-p27-p31-review.json'
sys.path.insert(0,str(ROOT/'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path):
    return json.loads((ROOT/path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT/path).read_bytes()).hexdigest()


components = ['docs/benchmarks/mathematics-first-proofs.json',
    'docs/benchmarks/group-prime-power-proofs.json', 'docs/benchmarks/interval-walk-proofs.json']
legacy_receipt = 'docs/benchmarks/group-curve-legacy-name-checkpoint.json'
if (ROOT/legacy_receipt).exists():
    components.append(legacy_receipt)
parity_receipt = 'docs/benchmarks/sign-parity-proofs.json'
if (ROOT/parity_receipt).exists():
    components.append(parity_receipt)
sources, checked = {}, {}
for path in components:
    receipt = read(path)
    assert receipt['passed']
    for name, axioms in receipt['axiomDependencies'].items():
        checked.setdefault(name,[]).append(dict(receipt=path,axioms=axioms))
    for source, expected in receipt['sourceSha256'].items():
        assert source not in sources or sources[source] == expected
        sources[source] = expected

bundles = []


def bundle(identifier, paper, location, claim, domain, endpoints, *,
           law='Deterministic on the stated mathematical domain; no sampling law is inferred.',
           cost='Algebraic correctness; operations are priced only by the separately named count theorems.',
           boundary='All endpoint guards and domain hypotheses remain explicit; native interpretation is separate.'):
    names = ['Cryptopals.'+name for name in endpoints]
    assert len(names) == len(set(names)), (identifier,names)
    bundles.append(dict(id=identifier,paperId=paper,primaryLocations=[location],claim=claim,
        domain=domain,law=law,costUnits=cost,boundary=boundary,theoremNames=names))


bundle('P25-01','P25','Section 3, pp. 922-923: stored jumps and distance recorders',
    'The actual cached update and tail-recursive walk preserve point=origin*g^distance, including the tame and wild initial states.',
    'Any commutative group and deterministic natural-valued jump schedule; cached entries equal the constructed powers.',
    ['FiniteIntervalWalk.cached_advance_eq','FiniteIntervalWalk.advance_invariant',
     'FiniteIntervalWalk.walk_invariant','FiniteIntervalWalk.tame_invariant','FiniteIntervalWalk.wild_invariant'])
bundle('P25-02','P25','Section 3, p. 922: collision distance subtraction',
    'Equality of computed walk points gives the candidate group equation; nonnegative subtraction and both inclusive interval guards are checked.',
    'Tame and wild distance invariants, equal points and the displayed subtraction/range premises; no unknown exponent is a program input.',
    ['FiniteIntervalWalk.collision_equation','FiniteIntervalWalk.candidate_of_collision',
     'FiniteIntervalWalk.candidate_sound','FiniteIntervalWalk.chase_at_collision'])
bundle('P25-03','P25','Section 3 stopping rule, with the implemented finite cap',
    'The chase checks the old distance before updating and the new point after updating; escape, rejected collision and fuel exhaustion have finite bounds.',
    'All inputs and deterministic schedules for fuel bounds; strictly positive jumps for the independent distance bound; a maximum jump for tame-distance bounds.',
    ['FiniteIntervalWalk.walk_distance_monotone','FiniteIntervalWalk.walk_distance_le',
     'FiniteIntervalWalk.chase_sound','FiniteIntervalWalk.chase_cost_le','FiniteIntervalWalk.chase_distance_budget',
     'CompleteIntervalWalk.trial_sound','CompleteIntervalWalk.trial_cost_le'],
    cost='Walk updates <= tameFuel+wildFuel; chase updates <= limit+1-initialDistance with positive jumps. Powering/precomputation and physical time are separate.')
bundle('P25-04','P25','Section 3 heuristic landing model versus complete implementation route',
    'The computed fast walk plus complete manual shifted BSGS returns the exact exponent for every jump schedule; its whole wrong-or-no-result event is empty.',
    'lower<=exponent<=upper, target=g^exponent and upper-lower<orderOf(g); includes zero fuels, arbitrary nonzero lower bounds, rejected/escaped fast paths and repeated subgroup points.',
    ['CompleteIntervalWalk.interval_power_unique','CompleteIntervalWalk.solve_sound',
     'CompleteIntervalWalk.complete_recovery','CompleteIntervalWalk.solve_cost_le',
     'BoundedSearchBudget.counted_search_cost_le'],
    cost='Separate bounds: tameFuel+wildFuel walk updates and 2*(sqrt(upper-lower)+1) BSGS table/probe iterations; BSGS stores O(sqrt(width)) baby entries.',
    boundary='The paper calls its independent-landing analysis crude/approximate. No tail or expected work for a fixed host partition is asserted; the deterministic fallback and its storage are part of the route.')
bundle('P25-05','P25','Interval reduction and the two challenge vectors; implementation specialization',
    'Exact base orders, residue/quotient reconstruction and finite bounds instantiate both published interval examples and every admitted confinement quotient.',
    'The certified published base and subgroup, canonical secret below its order, and a correct supplied residue for the quotient transformation.',
    ['Kangaroo.published_generator_exact_order','Kangaroo.published_reduced_base_exact_order',
     'Kangaroo.quotient_within_host_interval','Kangaroo.quotient_reconstruction',
     'Kangaroo.published_small_vector_exact_log','Kangaroo.published_large_vector_exact_log',
     'Kangaroo.confinement_quotient_checked_fast','Kangaroo.official_walk_and_table_iteration_caps'],
    boundary='The residue observation is a separate parent premise. These arithmetic certificates do not prove a tag/oracle distribution.')

bundle('P26-01','P26','Shanks meet-in-the-middle coverage; Pohlig-Hellman IV digit searches',
    'The first-insert BSGS program preserves representatives under duplicate points and returns a verified in-range logarithm; configured paired/split tables cover all cases.',
    'A commutative group, decidable equality and finite bound; uniqueness of the original exponent additionally needs an interval shorter than the base order.',
    ['SquarefreeSourceGroupSearch.ceiling_width_eq','SquarefreeSourceGroupSearch.successful_prefix_stable',
     'SquarefreeSourceGroupSearch.search_sound','SquarefreeSourceGroupSearch.search_recovers_with_cost',
     'ConfiguredGroupSearch.python_exact','ConfiguredGroupSearch.csharp_exact',
     'ConfiguredGroupSearch.python_none_iff','ConfiguredGroupSearch.csharp_none_iff'],
    cost='Table insertion/giant iteration counts differ from collision slot probes; no expected constant-time hashing premise.')
bundle('P26-02','P26','BSGS integer width and finite storage, implementation price',
    'Manual Newton iteration computes the exact floor root with a logarithmic loop bound; configured table work includes worst-case hash collisions.',
    'Natural integer root input and the configured finite search domain; arbitrary hash functions for worst-case slot probes.',
    ['ManualIntegerSquareRoot.manual_exact','ManualIntegerSquareRoot.manual_root_bounds',
     'ManualIntegerSquareRoot.manual_cost_log','ConfiguredSearchCounts.source_worst_case',
     'ConfiguredGroupSearch.source_32_bit_bounds','ConfiguredSearchCounts.array_32_bit_probe_bound'],
    cost='Newton loop tests, table allocation entries and slot examinations are separate units; the conservative slot bound is quadratic in the width, not square-root worst-case time.')
bundle('P26-03','P26','Pohlig-Hellman IV, order of the projected radix base',
    'A complete prime-factor screen is equivalent to exact order; dividing a positive exact order gives the exact projected order.',
    'Complete positive factorization for the screen; divisor of the known exact period for projection; arbitrary finite candidate-list membership for selector completeness.',
    ['FactoredGroupOrder.screen_iff_exact_order','FactoredGroupOrder.projected_order',
     'FactoredGroupOrder.selection_sound','FactoredGroupOrder.selection_complete','FactoredGroupOrder.selection_cost_le'])
bundle('P26-04','P26','Pohlig-Hellman III-IV, equations 21-39',
    'Every computed lower-digit prefix gives the next order-radix projection; the finite lifting loop returns exponent mod radix^e with its exact guard and work bounds.',
    'Exact positive base order N, radix>=2, radix^e divides N and target=g^exponent; prime radices specialize the paper, composite radices remain valid.',
    ['GroupPrimePowerDigits.digit_update','GroupPrimePowerDigits.projected_digit',
     'GroupPrimePowerLifting.lift_recovers','GroupPrimePowerLifting.local_log_sound',
     'GroupPrimePowerLifting.local_log_recovers','GroupPrimePowerLifting.local_log_cost_le'],
    cost='At most e*2*ceilingWidth(radix) BSGS table/probe iterations on admitted inputs; all attempts <= e*(2*ceilingWidth(radix)+1). Powers and inverses are separate.')
bundle('P26-05','P26','Pohlig-Hellman IV, equations 32-34 and CRT assembly',
    'Computed prime-power residues and manual generalized CRT return the canonical exponent. Repeated/overlapping factors are allowed when their LCM is the full order.',
    'Each radix>=2 and radix^e divides the exact period, complete LCM coverage and canonical target exponent; trivial period and exponent-zero branches are included.',
    ['GroupPrimePowerReconstruction.complete_collection','GroupPrimePowerReconstruction.assembled_result',
     'GroupPrimePowerReconstruction.solve_sound','GroupPrimePowerReconstruction.complete_reconstruction',
     'GroupPrimePowerReconstruction.solve_cost_le','GeneralizedCrtCorrectness.unique_canonical_solution',
     'SquarefreeSourceReconstruction.full_source_reconstruction'],
    cost='Sum of local digit-search counts; CRT arithmetic is separately specified. The earlier square-free source remains a supported specialization.',
    boundary='Exponent arithmetic is modulo the base order, e.g. p-1/q-1 for full prime-field unit groups; field moduli are not exponent moduli.')

bundle('P27-01','P27','Sections 3-4: short-curve formulas and changed constant coefficient',
    'The arithmetic addition/scalar programs depend on the common linear coefficient, while the canonical membership guard checks the actual constant coefficient and curve equation.',
    'Prime-field short-Weierstrass arithmetic; nonsingular curves for group semantics; canonical finite input coordinates and separate infinity handling.',
    ['InvalidCurve.doubling_independent_of_b','InvalidCurve.rhs_difference_is_b_difference',
     'AffinePointArithmetic.encode_add','AffineCoordinateValidation.finite_guard',
     'AffineCoordinateValidation.contains_iff_point','AffineCoordinateValidation.source_add_total',
     'AffineCoordinateValidation.source_scalar_total'],
    boundary='contains admits infinity as an arithmetic point, so it is not mislabelled the complete public-key validator. Public infinity exclusion and subgroup-order checks are separate required tests. Characteristic-two and other protocol examples are not this used subset.')
bundle('P27-02','P27','Section 3 Definition 1: public validation and exact point order',
    'Equation/canonical-coordinate validation supplies actual curve points; complete order screening supplies the exact requested order, including nonidentity quotient tests.',
    'Positive requested order with a complete prime factor list; combine finite membership, explicit public nonidentity and the computed group-order screen.',
    ['AffineCoordinateValidation.source_equation','AffineCoordinateValidation.finite_guard',
     'FactoredGroupOrder.screen_iff_exact_order','FactoredGroupOrder.selection_sound'],
    boundary='A zero x-only output alone is not a general infinity/order certificate. The four validation requirements remain individually visible; no protocol security theorem is inferred.')
bundle('P27-03','P27','Section 4.4 point/curve selection, mathematical finite completion',
    'Computed root/coordinate scans return the first actual accepted point or reject every coordinate; exact-order selection completes when a certified finite witness is present.',
    'Odd prime field for roots, one complete field scan, and a witness for any extra nonzero/order filter. The published filters have certified first-match outputs.',
    ['IntegerCurveCoordinates.lift_sound','IntegerCurveCoordinates.full_scan_none_iff',
     'IntegerCurveCoordinates.full_scan_complete','CyclicCoordinateEnumeration.scan_complete',
     'FactoredGroupOrder.selection_complete','ConcreteIntegerCoordinateFilter.prime_scan_exact',
     'ConcreteIntegerCoordinateFilter.combined_scan_exact'],
    cost='Coordinate/root/order tests counted separately; no assumed random curve-order density or fast first-success probability.')
bundle('P27-04','P27','Section 4.1 and footnote 1: signed residues and full reconstruction',
    'Finite point fibers give exactly both coordinate signs; manual signed CRT preserves all represented residues with its computed LCM, and bounded completion covers the canonical scalar sign class.',
    'Actual finite coordinate observation, exact base order, positive CRT moduli, signed residue satisfaction and the displayed stride/interval bounds.',
    ['CanonicalPointSigns.coordinate_eq_iff_sign','CanonicalPointSigns.points_exact',
     'SignedCrtRepresentatives.representatives_exact','SignedCrtRepresentatives.representatives_count_le',
     'CanonicalResidueCompletion.signed_crt_completion','CanonicalResidueCompletion.signed_crt_count'],
    boundary='The paper also describes CRT on squared residues with a modulus exceeding the squared scalar bound. The challenge route instead retains all signs and verifies complete bounded candidates. Neither route is credited with identifying a sign from x alone or with a tag-separation premise automatically proved.')
bundle('P27-05','P27','Point-counting prerequisite and challenge extension boundary',
    'All four published short-curve cardinalities and the twist cardinality are unconditional mathematical certificates; group order is not supplied as an unexplained constant.',
    'The exact certified prime field, nonsingular equations and point-order/finite-count dependencies of the published instances.',
    ['PublishedCurveOrdersCertified.all_published_orders'],
    boundary='The full parameterized Schoof/SEA algorithms and their costs are separately required and already constructed; their paper-level mapping belongs to R10.4c.2, not this cardinality certificate.')

bundle('P31-01','P31','Montgomery 10.3.1, pp. 260-261; EFD dbl-1987-m/dadd-1987-m',
    'The used X:Z doubling and known-difference addition agree with the affine group law; scaling, tangent/vertical and infinity branches are proved.',
    'Field and smooth-point hypotheses retained; each ratio theorem keeps its precise nonzero-denominator or nondegeneracy guard.',
    ['MontgomeryLadder.doubleXZ_affine','MontgomeryLadder.doubleXZ_ratio_eq_mathlib_addX',
     'MontgomeryLadder.differential_add_product_identity',
     'MontgomeryLadder.differentialAddXZ_projectiveX_eq_groupX_of_difference',
     'MontgomeryLadder.doubleXZ_projectiveX_eq_groupX_vertical',
     'MontgomeryLadder.projectiveX_doubleXZ_infinity',
     'MontgomeryLadder.differentialAddXZ_infinite_left_eq_groupX',
     'MontgomeryLadder.differentialAddXZ_infinite_right_eq_groupX'])
bundle('P31-02','P31','Montgomery p. 261 adjacent multiples and fixed binary schedule',
    'The adjacent-multiple bit recurrence and actual fixed-width decode track the scalar; the published base geometry covers every bounded scalar including wraparound and infinity.',
    'Scalar below 2^width for geometric decoding; valid published prime-order base and the complete geometric invariant.',
    ['MontgomeryLadder.abstractStep_tracks_prefix','MontgomeryLadder.abstractLadder_fixedWidth',
     'MontgomeryLadder.decode_msbBits_of_lt','MontgomeryLadder.hostLadderX_zero',
     'ConcreteChallenge60ScalarGeometry.global_step_represents',
     'ConcreteChallenge60ScalarGeometry.hostLadderX_all_bounded'],
    boundary='A truncated fixed-width scalar is not silently identified with the full scalar.')
bundle('P31-03','P31','Actual reduced-integer formula and final Fermat decoding',
    'The manual power/ladder source refines every field update and canonical result, including signed raw coordinates, zero/infinity decoding and exact scalar acceptance.',
    'Certified odd prime modulus, natural internal states and the exact scalar-width guard; field-program equivalence itself does not assume a regular affine state.',
    ['ProjectiveIntegerLadder.double_field','ProjectiveIntegerLadder.add_field',
     'ProjectiveIntegerLadder.ladder_field','ProjectiveIntegerLadder.checked_rejects_iff',
     'ProjectiveIntegerLadder.fixed_width_length','ConcreteProjectiveIntegerLadder.checked_base_scalar',
     'MontgomeryLadder.hostProjectiveX_correct','ConcreteCompletionValidation.public_nonzero'],
    boundary='Public nonzero is proved on the positive canonical base-subgroup domain; arbitrary zero x coordinates are not all infinity.')
bundle('P31-04','P31','Birational Montgomery/short conversion used by the challenge',
    'The exact coordinate change is an additive point equivalence, preserving scalar multiplication and base order; translated projective coordinates include infinity.',
    'The actual nonsingular published equations and their group points; signed integer coordinate normalization remains explicit.',
    ['ConcreteChallenge60Sign.published_curve_change','ConcreteChallenge60Sign.published_nonsingular_shift',
     'ConcreteChallenge60Sign.pointShift_add','ConcreteChallenge60Sign.published_scalar_point_shift',
     'ConcreteChallenge60Sign.published_scalar_x_shift','ConcreteChallenge60Sign.publishedMontgomeryBase_exact_order'])
bundle('P31-05','P31','Quadratic twist and finite-field order relation',
    'A nonsquare exchanges nonzero square/nonsquare fibers and preserves the paired zero count; complete curve and twist orders sum to 2p+2, with unconditional published orders.',
    'Odd finite field, a certified nonsquare and elliptic base/twist equations; scaled coordinate conversion is nonzero.',
    ['QuadraticTwistCount.paired_roots','QuadraticTwistCount.twist_lift_of_no_base_lift',
     'QuadraticTwistCount.paired_short_curve_card',
     'ConcreteChallenge60TwistCount.actual_curve_and_twist_order_sum',
     'PublishedCurveOrdersCertified.all_published_orders'],
    boundary='A base subgroup order and the full twist group order are different quantities; their signs and residues are not interchanged.')
bundle('P31-06','P31','Twist differential formulas and full ladder geometry',
    'The actual scaled twist formulas, opposite/infinite branches and complete scalar invariant interpret every base-rejected coordinate on its genuine twist.',
    'Nonzero scaling, odd field and smooth-point/nondegeneracy hypotheses of the general lemmas; the published specialization discharges those for all admitted scalar widths.',
    ['QuadraticTwistLadder.scaled_twist_equation','QuadraticTwistLadder.scaled_twist_double_groupX_all',
     'QuadraticTwistLadder.twist_differentialAddXZ_projectiveX_eq_groupX',
     'QuadraticTwistProjective.twist_ladderStepHost_opposite',
     'QuadraticTwistProjective.twist_ladderStepHost_infinity_left',
     'QuadraticTwistProjective.twist_ladderStepHost_infinity_right',
     'QuadraticTwistScalar.hostLadderX_matches_twist_group',
     'ConcreteProjectiveIntegerLadder.twist_scalar_field'])
bundle('P31-07','P31','Twist point selection and exact subgroup orders',
    'The integer filter equals the geometric predicate, uses width-valid calls, and returns the certified prime and combined-order projections at the exact first scan positions.',
    'The published field, complete prime-factor screens and actual seed/order certificates; canonical nonzero projections and all factor tests.',
    ['ConcreteIntegerCoordinateFilter.integer_acceptance_eq',
     'ConcreteIntegerCoordinateFilter.prime_scan_published','ConcreteIntegerCoordinateFilter.combined_scan_published',
     'ConcreteIntegerCoordinateFilter.published_call_width',
     'ConcreteChallenge60TwistCombinedExact.combinedProjected_exact_order',
     'ConcreteChallenge60TwistCombinedExact.combined_host_probe_valid'],
    cost='Each of seven default prime scans takes five coordinate tests; the combined scan takes one. Arithmetic within each test has separate component prices.')
bundle('P31-08','P31','Both point/root signs and manual signed CRT completion',
    'Computed canonical roots and their negatives give the complete x fiber, including coincident zero roots. Signed CRT keeps all compatible canonical residues and completes through a checked finite fallback.',
    'Odd prime field, actual coordinate observation, positive possibly overlapping moduli, complete signed satisfaction and the explicit safe-stride domain.',
    ['CanonicalRootSigns.roots_complete','CanonicalRootSigns.roots_zero',
     'CanonicalRootSigns.negative_equal_iff','CanonicalPointSigns.points_complete',
     'CanonicalResidueCompletion.complete_scalar_class','CanonicalResidueCompletion.signed_crt_completion',
     'ConcreteCanonicalResidueCompletion.all_crt_completion','ConcreteCanonicalResidueCompletion.all_crt_count',
     'ConcreteCanonicalResidueCompletion.maximum_width'],
    cost='At most 2^n signed residues and twice that many point/residue attempts; seven factors give <=256 pair attempts and quotient width <=886434.',
    boundary='The general result is a complete scalar sign class. It does not claim that x-only data identifies a unique sign in another-order transcript.')
bundle('P31-09','P31','Final sign check and universal completion beyond the published example',
    'An odd combined residue has an explicit ambiguous base-sign pair. The actual u=1 manual ladder supplies scalar parity; the computed candidate/sign selector then returns the exact scalar for every canonical value, including the tagged infinity/zero case.',
    'Odd exact base order, canonical scalar within the configured width, actual optional public coordinate and actual parity-coordinate observation, covered/canonical residues and the stated positive/safe stride; regular coefficient A+2 and odd prime field.',
    ['ConcreteCompletionValidation.integer_public_check_iff',
     'ConcreteCompletionValidation.completion_passes_integer_check',
     'ConcreteChallenge60Sign.same_xRep_has_base_sign',
     'ConcreteChallenge60Sign.published_xRep_and_twist_identify',
     'CrossOrderSignSeparation.odd_residue_ambiguity',
     'CrossOrderSignSeparation.published_ambiguous_pair',
     'CrossOrderSignSeparation.select_recovers',
     'UnitCoordinateLadderParity.field_ladder_parity',
     'UnitCoordinateLadderParity.integer_ladder_parity',
     'CompleteSignParity.encoded_coordinate_exists',
     'CompleteSignParity.published_integer_observation',
     'CompleteSignParity.public_complete_from_integer_observation',
     'CompleteSignParity.public_pair_attempt_count',
     'CompleteSignParity.whole_failure_event_empty',
     'SignParityBudget.classify_correct','SignParityBudget.classify_ne_none',
     'SignParityBudget.bad_event_subset_collision','SignParityBudget.conditional_total_tag_budget'],
    law='Direct coordinate completion is deterministic. A tag adapter keeps the explicit 256-bit wrong-tag law; classification error is contained in the candidate-observation collision event.',
    cost='One additional coordinate observation and at most two scalar-parity comparisons; the existing pair-attempt bound is unchanged.',
    boundary='The old combined-order unique-secret theorem remains the published instance with twistClass. Its universal extension now uses the additional parity observation, not an assumed separation of the old odd-order transcript. The native/oracle adapter must supply that observation and preserve the tagged public-coordinate meaning; no native adapter change is claimed here.')

names = sorted({name for row in bundles for name in row['theoremNames']})
assert len(bundles) == 24
missing = [name for name in names if name not in checked]
if missing:
    assert sys.argv[1:] == ['plan-query'], missing
    modules = sorted({'Solution8_58' if name.split('.')[1] == 'Kangaroo' else
        'Solution8_59' if name.split('.')[1] == 'InvalidCurve' else name.split('.')[1]
        for name in missing})
    audit = 'AuditGroupCurveLegacyScope'
    (ROOT/('lean/'+audit+'.lean')).write_text('\n'.join(['import '+m for m in modules]+['']+
        ['#print axioms '+name for name in missing])+'\n',encoding='utf8')
    protected = read(BASE+'controller-wip.json')['protectedSourceSha256']
    graph = {audit:modules}
    def visit_query(module):
        if module in graph:
            return
        path = 'lean/'+module.replace('.','/')+'.lean'
        if path not in sources:
            assert module in ['Pratt58','Solution8_58'], path
            sources[path] = digest(path)
        assert path not in protected and path in sources,path
        assert digest(path) == sources[path],path
        text = without_comments((ROOT/path).read_text(encoding='utf8'))
        graph[module] = [name for name in re.findall(r'^(?:public )?import ([\w.]+)',text,re.M)
            if (ROOT/('lean/'+name.replace('.','/')+'.lean')).is_file()]
        for dependency in graph[module]:
            visit_query(dependency)
    for module in modules:
        visit_query(module)
    order = []
    def sort(module):
        for dependency in graph[module]:
            if dependency not in order:
                sort(dependency)
        if module not in order:
            order.append(module)
    sort(audit)
    pins = {'lean/'+module.replace('.','/')+'.lean':digest('lean/'+module.replace('.','/')+'.lean') for module in order}
    refresh = ['Pratt58','Solution8_58']
    prior = {path:expected for path,expected in pins.items() if Path(path).stem not in [*refresh,audit]}
    plan = dict(modules=refresh,auditModule=audit,theoremNames=missing,rootModules=modules,
        order=order,graph=graph,sourceSha256=pins,selectedPrerequisiteSourceSha256=prior,
        baselineReceiptSha256={path:digest(path) for path in components})
    (ROOT/(BASE+'group-curve-name-audit-plan.json')).write_text(json.dumps(plan,indent=2)+'\n',encoding='utf8')
    print(json.dumps(dict(exactNames=len(missing),importRoots=len(modules),localSourceClosure=len(order),queryPrepared=True)))
    sys.exit(0)
roots = set()
declarations = {}
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b|^omit\b',re.M)
# Find only the modules explicitly named by this pure-mathematical matrix.
for name in names:
    family = name.split('.')[1]
    module = 'Solution8_58' if family == 'Kangaroo' else 'Solution8_59' if family == 'InvalidCurve' else family
    roots.add(module)
for module in sorted(roots):
    path = 'lean/'+module+'.lean'
    raw = (ROOT/path).read_text(encoding='utf8')
    assert digest(path) == sources[path]
    masked = without_comments(raw)
    namespace, = NAMESPACE.findall(masked)
    for match in THEOREM.finditer(masked):
        name = namespace+'.'+match.group(1)
        if name not in names:
            continue
        following = boundary.search(masked,match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        declarations[name] = dict(name=name,source=path,sourceSha256=sources[path],
            line=raw.count('\n',0,match.start())+1,exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest(),
            checkedByReceipts=[row['receipt'] for row in checked[name]],
            axiomDependencies=checked[name][0]['axioms'])
assert set(declarations) == set(names)
for row in bundles:
    row['exactDeclarations'] = [declarations[name] for name in row['theoremNames']]
protected = read(BASE+'controller-wip.json')['protectedSourceSha256']
graph = {}
def visit(module):
    if module in graph:
        return
    path = 'lean/'+module.replace('.','/')+'.lean'
    assert path not in protected and path in sources,path
    assert digest(path) == sources[path],path
    text = without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',text),path
    graph[module] = [name for name in re.findall(r'^(?:public )?import ([\w.]+)',text,re.M)
        if (ROOT/('lean/'+name.replace('.','/')+'.lean')).is_file()]
    for dependency in graph[module]:
        visit(dependency)
for root in sorted(roots):
    visit(root)
selected = {'lean/'+module.replace('.','/')+'.lean':sources['lean/'+module.replace('.','/')+'.lean'] for module in sorted(graph)}
review = dict(pureMathematicsOnly=True,mathematicalScopeReviewCompleted=True,
    paperIds=['P25','P26','P27','P31'],resultBundleCount=len(bundles),resultBundles=bundles,
    mappedExactEndpointCount=len(names),theoremNames=names,rootModules=sorted(roots),
    selectedSourceSha256=selected,importGraph=graph,componentReceipts={path:digest(path) for path in components},
    primaryReview=BASE+'group-primary-formula-review.json',primaryReviewSha256=digest(BASE+'group-primary-formula-review.json'),
    newRequiredRepairs=['P26-prime-power-lifting','P25-finite-walk','P31-universal-sign-separation'],
    requiredRepairsSourceClosed=True,finiteGroupAndCoordinateReviewComplete=True,
    fullPapersImplementedOrProved=False,randomLandingLawProved=False,
    universalNativeSecretRecoveryProved=False,hostOrOracleMeaningProved=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,freshCombinedSourceBuild=False,
    fullCurveOrderAlgorithmScopeNext='R10.4c.2',completeR104c1=False,completeGoal=False)
(ROOT/TARGET).write_text(json.dumps(review,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(papers=4,bundles=len(bundles),mappedEndpoints=len(names),roots=len(roots),selectedSourceClosure=len(graph),scopeReviewRecorded=True,completeR104c1=False)))

"""Map accepted P41 mathematics to exact declarations; no native imports."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = BASE + 'paper-scope-p41-review.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


components = ['docs/benchmarks/' + name + '.json' for name in [
    'mathematics-first-proofs', 'p41-legacy-math-proofs', 'p256-uniform-pair-proofs',
    'p41-observation-math-proofs', 'p41-signed-recovery-math-proofs',
    'p41-recovery-budget-math-proofs']]
receipts, sources, checked = {}, {}, {}
for path in components:
    receipt = receipts[path] = read(path)
    assert receipt['passed']
    for source, expected in receipt['sourceSha256'].items():
        assert source not in sources or sources[source] == expected, source
        sources[source] = expected
    for name, axioms in receipt['axiomDependencies'].items():
        checked.setdefault(name, []).append(dict(receipt=path, axioms=axioms))


def selected(receipt, predicate=lambda family: True):
    path = 'docs/benchmarks/' + receipt + '.json'
    return [name for name in receipts[path]['theoremNames'] if predicate(name.split('.')[1])]


def families(receipt, *chosen):
    result = selected(receipt, lambda family: family in chosen)
    assert result and {name.split('.')[1] for name in result} == set(chosen), chosen
    return result


bundles = []


def bundle(index, location, claim, domain, endpoints, *,
           law='Deterministic on the displayed domain; no point-population or protocol sampling law is inferred.',
           cost='Correctness and explicit finite source counts only; weighted arithmetic and complete recovery work are mapped separately.',
           boundary='Concrete host response/ABI/runtime interpretation is separate; every required arithmetic and controller premise remains visible.'):
    assert endpoints and len(endpoints) == len(set(endpoints)), index
    bundles.append(dict(id=f'P41-{index:02}', paperId='P41', primaryLocations=[location],
        claim=claim, domain=domain, law=law, costUnits=cost, boundary=boundary, theoremNames=endpoints))


baseline = selected('mathematics-first-proofs', lambda f: f.startswith('P256'))
assigned = set()


def baseline_part(predicate):
    result = [name for name in baseline if predicate(name.split('.')[1]) and name not in assigned]
    assigned.update(result)
    assert result
    return result


bundle(1, 'P41 pages 1 and 5: stated P-256 arithmetic and scalar/public-value setup; independently proved prerequisites',
    'The actual P-256 field/order are prime, the published base has its exact order, and canonical scalars have unique full public values. Coordinate and cardinality prerequisites are proved rather than supplied by primality software.',
    'The stated nonsingular P-256 curve and generator. Scalar uniqueness retains 0 <= k < order; generic group/field results retain their exact characteristic and represented-point guards.',
    baseline_part(lambda f: f in ['P256CurveParameters','P256FieldPrime','P256OrderPrime','P256GeneratorOrder','P256CurveCardinality','P256PublicConcrete']))
bundle(2, 'P41 pages 2-4: subtraction/correction selector and displayed random-operand rate',
    'Four 64-bit subtraction/correction words implement the exact faulty integer selector. Its canonical-operand trigger interval includes equality and the exact boundary. The exact uniform-pair cardinality and rational correction are derived symbolically.',
    'Every canonical primitive operand pair a,b < p. The independent uniform canonical-pair model is explicitly distinguished from coordinates, point-operation operands, useful probes and adaptive search.',
    families('p41-legacy-math-proofs','P256CarryFault','P256CarryLimb') + selected('p256-uniform-pair-proofs'),
    law='The deterministic interval is exact. The probability D/p-D*(D-1)/(2*p*p) applies only to independent uniform canonical primitive operands; it does not establish an observation hazard.',
    boundary='The paper uses an approximate random-operand scale. The finite boundary correction is a named-model precision clarification, not a claim that the published approximate scale is wrong.')
bundle(3, 'P41 pages 2-4: literal limb/flag primitives; source arithmetic independently refined',
    'Actual subtraction, addition, negation, inline doubling and halving register programs preserve the specified raw/canonical contracts, borrow/carry flags and bounded outputs. Noncanonical raw integers remain distinct until a proved conversion.',
    'Every bounded four-word input on each theorem signature; canonical-input and field-range premises are retained where required. Vulnerable and patched selectors remain separate.',
    baseline_part(lambda f: f.startswith(('P256Inline','P256RawSubtraction','P256RawAddition','P256Half','P256Sub','P256Neg'))))
bundle(4, 'P41 page 5: arithmetic used by point multiplication; independent manual Montgomery kernel refinement',
    'The actual internal/public multiplication, squaring and decode source programs, word-product folds, reduction tails, register frames and renamings equal their exact bounded integer arithmetic.',
    'The source-defined bounded register, multiplication, square and decode domains. Low-word, range and final selector conditions remain explicit; this is not a compiler or bigint-library theorem.',
    baseline_part(lambda f: f.startswith(('P256Montgomery','P256WideMontgomery','P256InternalMul','P256PublicMul','P256InternalSquare','P256PublicSquare','P256Square','P256Decode','P256PublicRenamings'))))
bundle(5, 'P41 pages 5-6: point addition/doubling and actual vulnerable arithmetic; independent full raw source model',
    'Complete raw point add, mixed add and double programs return bounded word results. Their reached, branch-sensitive field and geometric checks yield exactly the represented group laws, with zero/infinity/vertical/equal-point branches and signed operations retained.',
    'All bounded raw source inputs for raw-return claims. Group correctness additionally requires the actual computed field/geometric check and input representation. A failed check is not asserted equivalent to an observed error.',
    baseline_part(lambda f: f.startswith(('P256Mixed','P256Add','P256Point','P256RawPoint','P256Double','P256Simd','P256Vector','P256MulRegisterFrame','P256FieldPrimitives','P256Standalone','P256Move'))),
    boundary='The source-shaped integer/register/word arithmetic is proved. This does not infer that all vulnerable operands satisfy geometric checks or prove runtime instruction order/ABI identity.')
remaining = baseline_part(lambda f: f.startswith(('P256Scalar','P256Window','P256Select','P256Table')))
assert assigned == set(baseline), set(baseline) - assigned
bundle(6, 'P41 pages 6-8: precomputed table, signed five-bit selection and scalar loop',
    'The complete actual table, constant-time selector, 52-window extraction, signed raw scalar caller and public scalar reduction refine their integer/word programs. Bounded inputs return actual bounded results; rejection has an exact input-domain iff. Group interpretation retains the computed domain, with special zero/infinity completion.',
    'Every bounded raw input and scalar below 2^256. Canonical group use is a subset. Table bounds, all reached scalar checks, modular reduction and group representation premises are kept separately from raw API return.',
    remaining,
    cost='The raw scalar schedule has the checked literal 557180 instruction budget; table/selection/copy counts retain their own explicit source models. No CPU-cycle or average-case claim.')
bundle(7, 'P41 pages 4-5: noncanonical arithmetic propagation; fixed independent historical arithmetic witness',
    'A raw faulty subtraction initially has the same field residue, but the exact subsequent inline-double guard can change it. The pinned call-870 operands and next macro output exhibit a concrete field-residue difference.',
    'Canonical subtraction operands and the exact inline threshold. The call-870 theorem is a fixed arithmetic witness; its historical call number, y-limb transport and runtime ordering are external replay provenance.',
    families('p41-legacy-math-proofs','P256InlineDouble','P256HistoricalCall870'),
    boundary='Do not infer observable final-coordinate failure from every trigger or every field divergence. In particular infinity and later reconvergence are separately treated in the observation map.')
bundle(8, 'P41 pages 5-6: binary double-and-add explanation; separate challenge-permitted artificial model',
    'The complete artificial binary oracle has exact coefficient and operation traces, clear-observation exclusion, prefix inference, classifier soundness and final full-public-value bit disambiguation.',
    'The explicitly defined artificial point-operation fault relation and its clear oracle, encoded binary secrets and exact-order public group. This is not a replacement for historical signed-window recovery.',
    families('p41-legacy-math-proofs','FaultOracle'))
bundle(9, 'Challenge-permitted artificial model: complete finite partial-prefix route and independent manual table extension',
    'Actual partial scan results, including exhaustion before the first learned bit, determine a sound suffix interval. First-insert running-point, paired/split and masked array tables retain arbitrary hash collisions and return the exact canonical scalar under derived configured capacity.',
    'General table results retain exact-order, interval and capacity guards. The configured total fallback covers every leading-one encoded 32-bit secret on the certified challenge base, with sound accepted observations, including an empty learned prefix. Larger intervals retain the remaining-width guard.',
    selected('p41-legacy-math-proofs',lambda f: f.startswith('Fault66') and f not in ['Fault66HazardTree','Fault66FullBudget']),
    law='On the configured 32-bit domain the whole wrong-or-none event is empty, regardless of deterministic point-search exhaustion. No useful-point density is required.',
    cost='Exact finite source table/walk/probe/capacity bounds; this does not extend a 32-bit suffix capacity to every 125- or 256-bit scalar.')
bundle(10, 'P41 pages 6-8: Booth overlap, first-window ambiguity and leading zero windows',
    'Every 256-bit scalar has the exact visible signed source word and two-state overlap path. Zero trimming preserves value; both signs, zero runs and boundary labels retain their actual constraints. Carry-aware minimum completions cover every true canonical prefix without scalar/suffix enumeration.',
    'All canonical scalars, including zero and arbitrary leading/interior zero windows. Nonempty prefix completion retains nonnegativity, actual order cutoff and exact source-path semantics; the zero-suffix boundary is handled separately.',
    families('p41-legacy-math-proofs','P256Booth') + families('p41-signed-recovery-math-proofs','P256SignedSequence','P256SignedCompatibility') +
    families('p41-recovery-budget-math-proofs','P256SignedPathValue','P256RepresentativeCoverage'))
bundle(11, 'P41 pages 5 and 7: known-log shared-output comparison and false-positive postchecking',
    'Full and x-only normalization are defined from the actual vulnerable raw result, including rejection, infinity and invalid finite outputs. Known-log point proposals and independent manual reference comparisons equal the mathematical full/x observation. Conservative failed replies preserve candidates and still count as queries.',
    'All bounded raw inputs and canonical scalar/public-point pairs. Opposite points are deliberately indistinguishable by x alone. A trigger, failed geometric check or changed intermediate residue is not sufficient for final observable disagreement.',
    selected('p41-observation-math-proofs') + families('p41-recovery-budget-math-proofs','P256KnownLogProposal','P256ManualObservationProgram','P256ManualXObservation') +
    families('p41-signed-recovery-math-proofs','P256SignedObservationPolicy'),
    boundary='Runtime/protocol replies must realize the chosen full/x projection. Checking finite representatives does not prove all-suffix regional soundness or a quantitative population law.')
bundle(12, 'P41 pages 6-8: adaptive five-bit recovery and early public completion; complete source extension',
    'The actual finite controller derives every true candidate from the canonical source word, retains signed-prefix alternatives, filters counted attempts and advances only a singleton. Manual full-public readout prevents a wrong return for arbitrary observations. A streaming implementation preserves the entire report without retaining observation history.',
    'Every canonical P-256 secret and its full public point, beginning with no learned prefix. Total completion under GoodAlong is separate from unconditional no-wrong soundness; inconsistent or exhausted scans return no answer.',
    selected('p41-signed-recovery-math-proofs',lambda f: f not in ['P256SignedSequence','P256SignedCompatibility','P256SignedObservationPolicy']) +
    families('p41-recovery-budget-math-proofs','P256StreamingRecovery'),
    cost='At most 52 stages, 52*m attempted source calls and 1717 public checks; unavailable and uninformative proposals count on their actual branches.')
bundle(13, 'P41 pages 7-8: finite candidate simulation; complete bounded-producer extension',
    'Both boundary minima at 52 alignments yield at most 104 representatives per label. Public readout handles completed scalars first; the sampled pool has only proper prefixes and covers every true nonfinal prefix. The concrete one-proposal source derives availability from seed guards and increments its counter even on rejection.',
    'Reached prefixes of length <=52 with digits in [-16,16], all 33 labels and indices <104. Every accepted representative is canonical and has its tested source prefix. External seeds/replies are inputs, not supplied successful searches.',
    families('p41-recovery-budget-math-proofs','P256BoundedPattern','P256ProducerStorage'),
    boundary='The repaired +16 and completed-scalar-one regressions are source defects fixed before acceptance, not paper errata. Nonempty representative coverage does not prove suffix fidelity or positive separation probability.')
bundle(14, 'P41 page 9: practical yield estimates; independent exact whole-event reliability extension',
    'Actual wrong-or-none failure is contained in first true-label loss or surviving rival exhaustion along good preceding histories. Integer allocations bound the complete event by 2^-128 under explicit adaptive availability/separation and false-exclusion laws; no IID premise is silently added.',
    'P-256 canonical secrets, 52 stages, at most 33 labels, m=140*B with 1<=B<=2^32 and false-exclusion mass <=2^-175. The exact-retention variant uses m=139*B. Older 30/123-stage binary allocations remain separately qualified.',
    selected('p41-recovery-budget-math-proofs',lambda f:f.startswith(('P256SignedScanPrefix','P256SignedFailureEvents','P256SignedAdaptive','P256SignedReliability'))) +
    families('p41-legacy-math-proofs','Fault66HazardTree','Fault66FullBudget'),
    law='Conditional on the displayed AlongLaw for the actual bounded source and every required adaptive history. Neither the paper benchmarks nor primitive-pair probability establishes this law for physical point operands or deterministic coordinate scans.',
    cost='Complete finite attempt/query caps, including unavailability, uninformative replies, true rejection and no answer; no unbounded repeat-until-success search.')
bundle(15, 'P41 page 9 cost context; independent complete mathematical source/work composition',
    'Value-preserving manual-loop and prediction meters, reachable prefix/counter invariants and actual counted reports yield complete weighted work. The concrete source, streaming report, independent verifier and whole conditional failure theorem are composed at the actual initial entry.',
    'The supported finite P-256 arithmetic-kernel domains, including 521-bit minimum absolute magnitude, bounded raw coordinate cross products and configured counters. Logical controller payload is at most 737 bits per frame; external streams, kernel scratch, object headers and stack allocation are excluded.',
    families('p41-recovery-budget-math-proofs','IntegerJacobianScalarMeter','P256ControllerControlMeter','P256ProducerMeter','P256ProducerRecoveryWork','P256ProducerPriceExpansion'),
    law='No wrong return for arbitrary input observations. Whole wrong-or-none <=2^-128 under the exact adaptive law stated by streaming_whole_failure_bound; no new physical population theorem.',
    cost='At most 3432 raw/manual comparisons per proposal, 256 manual scalar-loop doubles and <=256 additions, 557180 literal raw instructions and 192 table-word transfers per comparison, plus explicit filter/control/reference/API/entropy/reply prices. Weighted complete-kernel calls, not CPU cycles, ABI or whole-runtime heap complexity.')

names_needed = sorted({name for row in bundles for name in row['theoremNames']})
assert all(name in checked for name in names_needed)
for path in components[1:]:
    assert set(receipts[path]['theoremNames']) <= set(names_needed), path
assert set(baseline) <= set(names_needed)
protected = read(BASE + 'controller-wip.json')['protectedSourceSha256']
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b|^omit\b', re.M)
declarations, declaration_modules = {}, {}
needed_families = {name.rsplit('.',1)[0] for name in names_needed}
# Most declarations use their namespace as filename. The legacy component
# also deliberately declares FaultOracle/P256CarryFault across alias files.
candidate_sources = {'lean/'+family.rsplit('.',1)[-1]+'.lean' for family in needed_families}
candidate_sources.update(receipts['docs/benchmarks/p41-legacy-math-proofs.json']['sourceSha256'])
for path in sorted(sources):
    if path in protected or not path.endswith('.lean') or path not in candidate_sources:
        continue
    raw = (ROOT/path).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespaces = NAMESPACE.findall(masked)
    if len(namespaces) != 1 or namespaces[0] not in needed_families:
        continue
    assert digest(path) == sources[path], path
    for match in THEOREM.finditer(masked):
        name = namespaces[0]+'.'+match.group(1)
        if name not in names_needed: continue
        assert name not in declarations,name
        following = boundary.search(masked,match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        declarations[name] = dict(name=name,source=path,sourceSha256=sources[path],
            line=raw.count('\n',0,match.start())+1,exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest(),
            checkedByReceipts=[item['receipt'] for item in checked[name]],axiomDependencies=checked[name][0]['axioms'])
        declaration_modules[name] = path.removeprefix('lean/').removesuffix('.lean').replace('/','.')
assert set(declarations) == set(names_needed),set(names_needed)-set(declarations)
for row in bundles: row['exactDeclarations']=[declarations[name] for name in row['theoremNames']]
graph = {}


def visit(module):
    if module in graph:return
    path = 'lean/'+module.replace('.','/')+'.lean'
    assert path not in protected and path in sources,path
    assert digest(path)==sources[path],path
    code=without_comments((ROOT/path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b',code),path
    graph[module]=[]
    for line in code.splitlines():
        header=re.match(r'^(?:public )?import ([\w.]+)\s*$',line)
        if header:
            child=header[1]
            if (ROOT/('lean/'+child.replace('.','/')+'.lean')).is_file():graph[module].append(child)
        elif re.search(r'\bimport\b',line):raise AssertionError(('Unsupported import',path,line))
    for child in graph[module]:visit(child)


roots=sorted(set(declaration_modules.values()))
for module in roots:visit(module)
selected_sources={'lean/'+m.replace('.','/')+'.lean':sources['lean/'+m.replace('.','/')+'.lean'] for m in sorted(graph)}
review=dict(pureMathematicsOnly=True,mathematicalScopeReviewCompleted=True,paperIds=['P41'],
    resultBundleCount=len(bundles),resultBundles=bundles,mappedExactEndpointCount=len(names_needed),
    theoremNames=names_needed,rootModules=roots,importGraph=graph,selectedSourceSha256=selected_sources,
    componentReceipts={p:digest(p) for p in components},baselineP256Names=len(baseline),
    primaryReview=BASE+'p41-result-scope-primary-review.json',primaryReviewSha256=digest(BASE+'p41-result-scope-primary-review.json'),
    completedRequiredRepairs=['P41-C1','P41-R1','P41-R2','P41-R3','P41-R3.4C'],
    confirmedNewPaperErrata=[],namedModelPrecisionClarification='Uniform canonical primitive-pair boundary correction; approximate published scale retained.',
    noRequiredMathematicsMovedToNativeHandoff=True,allRequiredComponentsMapped=True,
    physicalPopulationLawsProved=False,wholeFailureGuaranteeUnconditional=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,fullPaperReproducedAtNativeABINiveau=False,
    fixedFixtureOnlyUsedAsGeneralProof=False,freshCombinedSourceBuild=False,completeP3=True,
    completeR104d2=False,completeR104d=False,completeMathematics=False,completeGoal=False)
(ROOT/TARGET).write_text(json.dumps(review,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(paper='P41',bundles=len(bundles),exactNames=len(names_needed),localSourceClosure=len(selected_sources),reviewPrepared=True)))

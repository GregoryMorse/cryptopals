"""Prepare exact declaration/result mappings; this does not accept a proof gate."""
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


def family(document):
    text = (ROOT/('docs/'+document+'.md')).read_text(encoding='utf8')
    return re.findall(r'^\| `([^`]+)`', text, re.M)


state = read(BASE+'controller-wip.json')
baseline_paths = [
    'docs/benchmarks/paper-scope-p1-p15.json',
    'docs/benchmarks/mathematics-first-proofs.json',
    'docs/benchmarks/lll-parameter-full-proofs.json',
    'docs/benchmarks/paper-scope-p25-p27-p31.json',
    'docs/benchmarks/paper-scope-p28-p30a.json',
]
baselines = {path: read(path) for path in baseline_paths}
known_sources, known_names = {}, set()
for path, receipt in baselines.items():
    assert receipt['passed']
    for source, expected in receipt['sourceSha256'].items():
        assert source not in known_sources or known_sources[source] == expected
        known_sources[source] = expected
    known_names.update(receipt['axiomDependencies'])

bundles = []


def add(paper, location, claim, domain, boundary, modules, *, kind='selected-mathematics', law=None):
    index = 1+sum(row['paperId'] == paper for row in bundles)
    bundles.append(dict(id=f'{paper}-{index:02}', paperId=paper,
        primaryLocations=location, claim=claim, domain=domain,
        law=law or 'Deterministic algebra/finite computation on the stated domain; no random population or successful-output law is supplied.',
        costUnits='Exact scalar/group/lattice arithmetic unless a separately mapped work theorem explicitly counts source operations or elementary bit work.',
        boundary=boundary, modules=modules, scopeKind=kind,
        formalPaperTheoremTransferred=kind == 'selected-mathematics'))


add('P32', ['Another Look section 2.2.4, PDF pages 5-6'],
    'The inverse verification coefficient constructs a new generator/public pair with the same verification point; nonzero original point gives a nonidentity new base.',
    'Prime q, additive commutative ZMod(q)-module, nonzero coefficient and, for nonidentity, nonzero original verification point.',
    'This algebra does not provide a suitable scalar from an arbitrary failed coefficient or establish a random parameter-search law.',
    ['DuplicateSignatureECDSA'])
add('P32', ['section 2.2.4, actual challenge-61 scalar/point specialization'],
    'The actual signature scalar identities and curve computation give the same x-coordinate after changing both generator and public point, with both changed points different from their originals.',
    'The exact published prime-order curve base and literal signature/chosen scalars; all modular equalities and nonce point are kernel checked.',
    'This is a deterministic admitted fixture, not a universal suitable-parameter search guarantee.',
    ['ConcreteDuplicateECDSA61Arithmetic', 'ConcreteDuplicateECDSA61'])
add('P32', ['section 2.2.4, order-n generator/domain requirements'],
    'A coprime scalar preserves exact point order; the actual forged base/public, original public and verification point have the proved prime order. The new points are nonidentity and the signature/private scalar ranges hold.',
    'General exact-order/coprime-scalar statement; concrete specialization discharges every scalar gcd, order-primality and range condition.',
    'Verification equality alone was insufficient domain evidence; these endpoints explicitly complete the actual point-order obligations.',
    ['DuplicateSignatureDomain61'])
add('P32', ['Another Look section 2.2.2, PDF page 4'],
    'Local exponent residues transfer the two discrete logarithms to a product-modulus verification, and an inverse modulo the lcm of local periods gives the corresponding private-exponent roundtrip.',
    'Positive/coprime modulus and local period/logarithm, exponent-congruence, inverse and message-bound premises exactly as declared.',
    'The generic theorem states local postconditions explicitly; the concrete theorem below discharges them. Generalized CRT does not assume coprime periods.',
    ['DuplicateSignatureRSA'])
add('P32', ['section 2.2.2, smooth-order and prime-factor requirements'],
    'The actual replacement primes have kernel-checked Lucas certificates and complete prime factor lists for their predecessor orders.',
    'The exact replacement integers and complete local factor lists; trial division/Lucas arithmetic are manual mathematical certificates.',
    'No claim is made that a randomly proposed smooth integer is prime or that a suitable prime is found within an unproved trial cap.',
    ['Pratt61', 'DuplicateRSA61FactorTables', 'DuplicateRSA61TrialPrime'])
add('P32', ['section 2.2.2, concrete public/private key construction'],
    'The actual p/q local logarithm and period certificates, exponent CRT residues and inverse discharge copied-signature verification and private roundtrip for the literal replacement modulus. The general common-period/CRT theorem proves private-key correctness for every residue, including zero divisors.',
    'All local powers, primality, coprimality, exponent residues, inverse and final message bounds are checked constants, not unresolved hypotheses.',
    'This certifies the constructed key. It does not bound the probability of discovering new suitable RSA parameters.',
    ['ConcreteDuplicateRSA61Inputs', 'ConcreteDuplicateRSA61P', 'ConcreteDuplicateRSA61Q', 'ConcreteDuplicateRSA61', 'DuplicateSignatureRSAAllResidues61'])
group = baselines['docs/benchmarks/paper-scope-p25-p27-p31.json']
group_rows = [row for row in group['resultBundles'] if row['paperId'] == 'P26']
group_modules = sorted({d['source'][5:-5] for row in group_rows for d in row['exactDeclarations']})
add('P32', ['section 2.2.2, Pohlig-Hellman and compatible CRT dependencies; accepted P26 scope'],
    'The complete finite local-log/prime-power lifting and generalized CRT programs compute canonical compatible residues, or correctly reject an unsatisfiable system.',
    'Actual exact-order, radix/factor coverage and finite canonical range; generalized CRT permits positive overlapping moduli.',
    'Reuse the accepted P26 algorithm proofs. Literal signature fixtures alone are not the general local-log/CRT algorithm theorem.',
    group_modules)
add('P33', ['Boneh-Venkatesan author abstract; original DH high-bit oracle is context only'],
    'The actual signature relation is rearranged into the hidden-number congruence used by our scaled witness.',
    'Prime modulus and nonzero signature-times-scale denominator; no DH oracle or uniformity hypothesis is imported.',
    'The original DH high-bit hardness/recovery theorem is not transferred or claimed formalized; only the actual challenge equation is mapped.',
    ['BiasedECDSALatticeWitness'], kind='context-equation-map')
add('P34', ['HPL-1999-90 section 2, equations (1)-(3), PDF pages 2-4'],
    'The actual nonce congruence, host-shaped diagonal/two-row basis and signed integer combination produce coordinates (-scale*bias, -d, q).',
    'General dimension and explicit signature congruences; the exact twenty equations and host basis are separately instantiated.',
    'Existence of this short vector is not an exposure or successful-output theorem. The challenge uses a scaled embedding rather than the report Babai/CVP schedule.',
    ['BiasedECDSALatticeWitness', 'BiasedECDSAHostBasis62', 'ConcreteBiasedECDSA62'])
add('P34', ['section 2 lattice construction, actual source rank/guard refinement'],
    'The general scaled basis is triangular, has nonzero determinant and independent rows; the actual matrix inherits these facts and satisfies the guarded initialization domain.',
    'Nonzero modulus/scale, arbitrary prefixes and all finite dimensions; actual source equality and nonzero diagonal are derived.',
    'No external rank oracle, successful initialization, determinant expansion or stored orthogonal table is assumed.',
    ['LllBasisFullRank62', 'ConcreteLll62FullRank'])
add('P34', ['section 2 lattice construction; integer-operation source refinement'],
    'Every valid actual array row operation preserves dimensions and the full integer lattice; the complete fixed replay and certified witness belong to the original host-shaped lattice.',
    'Well-formed rectangular arrays and source index-order guards; the fixed complete operation receipt discharges those guards.',
    'Lattice preservation alone does not assert that the algorithm selected the correct rounding or branch decisions.',
    ['LllArrayLattice62', 'ConcreteLll62Lattice'])
add('P34', ['section 2 short-solution identification; exact fixed-input replacement for a heuristic'],
    'The full 9966-iteration/106380-decision source certificate proves the actual total reducer output and its row-one private-key witness, with the exact 15417-operation replay.',
    'The exact admitted twenty-signature fixture, source initializer and all numerical certificate blocks checked by the kernel.',
    'This deterministic source result does not establish exposure for an arbitrary fresh set of signatures.',
    ['ConcreteLll62NumericalCertificate', 'ConcreteLll62Result'])
add('P34', ['section 2 actual post-reduction extraction and public-point disambiguation'],
    'The actual full-row scan orients the sentinel sign, returns a canonical scalar and tests the prime-order public point; the real check accepts the target and rejects every other canonical candidate, so the fixed scan returns d.',
    'Rows of exact dimension 22 with sentinel absolute value q; actual base exact order and canonical scalar bounds are proved, rather than passed as unresolved checker assumptions.',
    'The public predicate is compared with the group check on row candidates. Native point representation/adaptation remains separate evidence.',
    ['ConcreteLll62Extractor', 'ConcreteLll62PublicCheck'])
add('P34', ['section 2 identification heuristic; explicit wider-domain geometric replacement'],
    'For the actual total reducer a finite orthogonal separation certificate implies signed exposure and canonical planar readout. The actual fixed first-vector gap is disproved by an explicit shorter nuisance direction.',
    'Independent input, same-lattice valid reference and exact norm separation; both sentinel signs and integer axis shifts are covered.',
    'The sufficient domain is not asserted for the fixed rank-22 input; that input instead uses the checked row-one result. No arbitrary-data exposure law follows from LLL quality.',
    ['LllCompleteReadout62', 'LllPlanarReadout62', 'ConcreteLll62DirectionObstruction'])
add('P35', ['2002 manuscript Lemmas 1-2, PDF page 8; Theorems 9-11, PDF pages 14-15'],
    'The probability-transfer audit retains independent nonce/message sampling, the hash condition, sufficiently-large-q regime and alternative CVP-infinity oracle. Exact arithmetic compares the quoted 1/q term and its square with 2^-128 for our q.',
    'The comparison is deterministic rational arithmetic only. No theorem from this paper has been transferred to the actual twenty-signature/low-zero-bit sampler and reducer.',
    'One 1/q term exceeds our target. Squaring it suffices numerically but does not prove applicability or independent repetitions. The original exponential-sum/discrepancy/CVP theorems are not falsely claimed formalized.',
    ['LatticeProbabilityBoundary62'], kind='supporting-probability-transfer-audit',
    law='No transferred population law. The paper conditions and asymptotic alternative algorithm are explicitly separated from the actual fixture and sufficient-domain results.')

p36 = [
    (['section 1 exact basis operations; source rational refinement'], 'Manual normalized rational operations and the exact nearest-integer rule, including negative values, half ties and all denominator guards.', ['LllRationalNormalization62', 'LllNearestInteger62']),
    (['section 1 Gram-Schmidt equations and basis construction'], 'Complete finite dot/projection/Gram-Schmidt construction, orthogonality, positive residuals, derived used coefficients and successful initialization from independence.', ['LllProjectionLoop62']+family('LLL_GRAM_SCHMIDT')),
    (['section 1 size reduction, swaps and algorithm invariant'], 'Actual global state, descending size loop, adjacent swap, reconstruction and processed-prefix invariants for arbitrary independent rectangular integer bases.', family('LLL_REDUCTION_INVARIANT')),
    (['section 1 integer basis transformations'], 'Integer row subtraction/permutation and actual array refinement preserve the full integer lattice and admissible dimensions.', ['IntegerLatticeRowOperations', 'LllArrayLattice62']),
    (['section 1 integer potential, termination and input-height argument'], 'Positive integral Gram-prefix potential and exact ratio decrease prove total default execution, reducedness, lattice equality and input-height swap/iteration bounds.', family('LLL_TERMINATION')),
    (['section 1 algorithm and parameter remark on scan label 29'], 'Actual control, processed-prefix preservation, well-founded completion and total initialized reduction are proved for every rational 1/4 < delta < 1.', ['LllParameterControl62', 'LllParameterTermination62']),
    (['section 1 termination discussion and general-parameter specialization'], 'A derived ceil(1/(1-delta)) halving block gives the parameter-sensitive input-height iteration bound; exact default state/count specialization and constants 50/37 and 100 are proved.', ['LllParameterQuantitative62', 'LllParameterDefault62']),
    (['section 1 Proposition 1.6 and its parameter remark; Propositions 1.11-1.12'], 'First/all-row approximation, independent competitors, attained successive minima, Euclidean radii and volume/product/Hermite bounds hold for the actual reduced output, including the general alpha=4/(4*delta-1) family.', family('LLL_QUALITY')+['LllParameterQuality62']),
    (['section 1 coefficient growth and complexity argument'], 'Norms, row coordinates, partial reductions, integer multipliers and all reached-frontier integer heights have input-derived bounds.', family('LLL_MAGNITUDE_BOUNDS')),
    (['section 1 exact rational/Gram determinant representation'], 'Normalized rational denominators and used coefficient/norm tables are input-bounded; manual normalization and fresh source-checker correspondence retain every guard.', family('LLL_RATIONAL_REPRESENTATION')),
    (['section 1 complexity; explicit manual scalar-work refinement'], 'Raw normalized scalar operands, Euclidean work, rounding and actual source initialization dots have complete elementary bit-work bounds.', family('LLL_SCALAR_ARITHMETIC')),
    (['section 1 complexity; exact source expression refinement'], 'Literal arithmetic-expression graphs and reached operands bound every source projection, size update, swap and Lovasz comparison, including normalized output arithmetic.', family('LLL_EXPRESSION_WORK')),
    (['section 1 Proposition 1.26 and complexity discussion; supported source cost model'], 'Complete actual default initialization/reduction/fresh checking has the proved explicit degree-eleven elementary bit-work polynomial, including loop/data/normalization charges.', family('LLL_POLYNOMIAL_WORK')),
    (['section 1 actual algorithm decisions; source certificate refinement'], 'Complete source decisions, finite trace verification and array correspondence are proved; a valid row-operation trace alone is not accepted as the algorithm trace.', family('LLL_DECISION_TRACE')),
]
for location, claim, modules in p36:
    add('P36', location, claim,
        'All rank, finite-index, nonzero-denominator and valid-state conditions in the exact declarations are retained. The parameter family assumes rational 1/4 < delta < 1; default source/refinement/work endpoints use delta=99/100.',
        'Only lattice-basis reduction and used quality/complexity results are transferred. Rational-polynomial factorization is a separate application. General-parameter iteration/quality does not silently inherit a uniform default bit-work constant or a hidden-key exposure law.',
        modules)

stop = re.compile(r'^(?:theorem|lemma|def|abbrev|structure|inductive|class|instance|end|namespace|private|set_option|attribute|@\[)\b', re.M)
declarations = {}
for module in sorted({m for row in bundles for m in row['modules']}):
    source = 'lean/'+module.replace('.', '/')+'.lean'
    assert source not in state['protectedSourceSha256']
    raw = (ROOT/source).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespace, = NAMESPACE.findall(masked)
    entries = []
    for match in THEOREM.finditer(masked):
        following = stop.search(masked, match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        entries.append(dict(name=namespace+'.'+match.group(1), source=source,
            sourceSha256=digest(source), line=raw.count('\n', 0, match.start())+1,
            exactDeclarationBlock=block, declarationBlockSha256=sha256(block.encode()).hexdigest()))
    assert entries, module
    declarations[module] = entries
for row in bundles:
    row['exactDeclarations'] = sorted([entry for module in row['modules'] for entry in declarations[module]], key=lambda d:d['name'])
    row['theoremNames'] = [entry['name'] for entry in row['exactDeclarations']]

names = sorted({name for row in bundles for name in row['theoremNames']})
roots = sorted(declarations)
sources, graph, order = {}, {}, []


def visit(module):
    if module in graph:
        return
    source = 'lean/'+module.replace('.', '/')+'.lean'
    assert source not in state['protectedSourceSha256']
    sources[source] = digest(source)
    code = without_comments((ROOT/source).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b', code), source
    graph[module] = [name for name in re.findall(r'^(?:public )?import ([\w.]+)', code, re.M)
        if (ROOT/('lean/'+name.replace('.', '/')+'.lean')).is_file()]
    for child in graph[module]:
        visit(child)
    order.append(module)


for module in roots:
    visit(module)
fresh_sources = [m for m in order if known_sources.get('lean/'+m.replace('.', '/')+'.lean') != sources['lean/'+m.replace('.', '/')+'.lean']]
fresh_names = sorted(set(names)-known_names)
query_roots = sorted({entry['source'][5:-5] for row in bundles for entry in row['exactDeclarations'] if entry['name'] in fresh_names})
audit = ''.join('import '+module+'\n' for module in query_roots)+'\n'+''.join('#print axioms '+name+'\n' for name in fresh_names)
assert state['liveOwnedProcess'] is None or state['liveOwnedProcess']['module'] != 'AuditLatticePaperScope'
(ROOT/'lean/AuditLatticePaperScope.lean').write_text(audit, encoding='utf8')
result = dict(status='draft-pending-fresh-source-name-checks', pureMathematicsOnly=True,
    paperIds=['P32','P33','P34','P35','P36'], resultBundles=bundles,
    theoremNames=names, rootModules=roots, selectedSourceSha256=sources, importGraph=graph,
    sourceTopologicalOrder=order, requiredFreshSourceModules=fresh_sources,
    requiredFreshNameQuery=fresh_names, freshQueryRoots=query_roots,
    baselineReceiptSha256={path:digest(path) for path in baseline_paths},
    primaryReview=BASE+'lattice-primary-review.json',
    primaryReviewSha256=digest(BASE+'lattice-primary-review.json'),
    expectedBundleCounts={paper:sum(row['paperId']==paper for row in bundles) for paper in ['P32','P33','P34','P35','P36']},
    protectedSourceSha256=state['protectedSourceSha256'], completeR104c3=False, completeGoal=False)
target = ROOT/(BASE+'lattice-paper-scope-plan.json')
target.write_text(json.dumps(result,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(resultBundles=len(bundles), mappedExactNames=len(names), localSources=len(sources),
    freshSourceModules=fresh_sources, freshQueryNames=len(fresh_names), allSourceChecksPending=True)))

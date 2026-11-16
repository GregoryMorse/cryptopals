"""Exact P40-P40a mathematics review; no native protocol imports or execution."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = BASE + 'paper-scope-p40-p40a-review.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


components = ['docs/benchmarks/complete-polynomial-proofs.json','docs/benchmarks/gcm-paper-legacy-proofs.json']
receipts, sources, checked = {}, {}, {}
for path in components:
    receipt = receipts[path] = read(path)
    assert receipt['passed']
    for source, expected in receipt['sourceSha256'].items():
        assert source not in sources or sources[source] == expected, source
        sources[source] = expected
    for name, axioms in receipt['axiomDependencies'].items():
        checked.setdefault(name, []).append(dict(receipt=path, axioms=axioms))


def names(family, *endpoints):
    return ['Cryptopals.' + family + '.' + name for name in endpoints]


def families(receipt, *selected):
    path = 'docs/benchmarks/' + receipt + '.json'
    result = [name for name in receipts[path]['theoremNames'] if name.split('.')[1] in selected]
    assert result and {name.split('.')[1] for name in result} == set(selected)
    return result


bundles = []


def bundle(identifier, location, claim, domain, endpoints, *,
           law='Deterministic on the displayed mathematical domain; no fresh sampling or population law.',
           cost='Algebraic correctness; finite source counts are claimed only by the separately mapped work endpoints.',
           boundary='Native byte/runtime/packet-oracle interpretation is an explicit parent handoff; no ideal-cipher security theorem is inferred.'):
    assert endpoints and len(endpoints) == len(set(endpoints)), identifier
    bundles.append(dict(id=identifier, paperId=identifier.split('-')[0], primaryLocations=[location],
        claim=claim, domain=domain, law=law, costUnits=cost, boundary=boundary, theoremNames=endpoints))


bundle('P40-01', 'Used characteristic-two finite-field factorization lineage; canonical source normalization',
    'Unique canonical word polynomials, exact trim/monic/scalar normalization, reconstruction and public raw-input guards preserve the original polynomial.',
    'Every raw word-coefficient list. Zero is rejected; nonzero constants return their leading scalar and no irreducible entries. Inversion retains its nonzero leading-word guard.',
    families('complete-polynomial-proofs', 'PolynomialWordCanonical', 'PolynomialNormalization63'),
    boundary='This is the actual source route over the verified 2^128 field. The original paper full text was inaccessible; no unverified original section number, full-text erratum or unrelated integer/rational factorization is claimed.')
bundle('P40-02', 'Square-free decomposition prerequisite and actual characteristic-two source extension',
    'The complete Yun and derivative-zero recursion, indexed coefficient square roots, multiplicity doubling and stable source sort reconstruct square-free pairwise-coprime layers with exact original multiplicities.',
    'Every nonzero monic canonical input, including constants, repeated factors and entirely inseparable characteristic-two inputs; strict root/loop degree descent is derived.',
    families('complete-polynomial-proofs', 'YunSource63', 'YunSeparation63', 'PolynomialEvenCoefficients63',
        'SquareFreeSource63', 'StableMultiplicitySort63', 'SquareFreeDegreeBudget63'),
    cost='Exact Yun rounds, square-root bit/degree depth, degree weight, layer count and sorting/whole-core division/gcd budgets retain the named input degree; no sampling law.')
bundle('P40-03', 'Distinct-degree stage and actual cached source controller',
    'Actual cached modular Frobenius/gcd branches and exact quotient checks preserve reconstruction, classify every bucket and produce the final irreducible tail in increasing degree order.',
    'Nonzero monic canonical square-free input; the source square-free check accepts exactly this domain. The cached state/remainder, exact division and stopping invariants are derived.',
    families('complete-polynomial-proofs', 'DdfCachedArithmetic63', 'DdfCachedState63', 'DdfCachedLoop63',
        'DdfCachedResult63', 'DdfCachedExactDivision63'),
    cost='At most the input degree in actual counted DDF iterations; finite loop/source guards and early stopping are included.')
bundle('P40-04', 'Equal-degree power/gcd splitting; specialized deterministic source prefix',
    'Manual modular powers have their exact component residue, cubic identity and proper-gcd meaning. The actual eight-seed guarded prefix and specialized 136-seed linear path are sound, finite and first-match.',
    'Certified same-degree square-free monic buckets. Cubic powers require the preliminary unit gcd; degree-one separation includes the eight mixed seeds and all 128 descending bit multiples of X.',
    families('complete-polynomial-proofs', 'PolynomialWordPower63', 'EdfCubicIdentity63', 'EdfLinearScan63', 'EdfFastPrefix63'),
    cost='At most 16 gcd tests/eight powers in the fast prefix; at most 1024*d power iterations and 2048*d polynomial multiplications per prefix. Degree-one path has 136 tested seeds.',
    boundary='Fixed source seeds receive no randomized Cantor-Zassenhaus success probability. Average randomized complexity is not transferred to this deterministic prefix.')
bundle('P40-05', 'Equal-degree complete trace splitting and exact recursive source extension',
    'Computed proper-gcd children retain coprimality, exact degree sum and strict descent. Complete basis trace fallback finds a split whenever reducible, and actual left-then-right recursion returns an exact irreducible product.',
    'Certified monic canonical square-free buckets with positive common factor degree and all coefficient-count dimension guards derived. No successful split, supplied factor list or exhausted-search assumption.',
    families('complete-polynomial-proofs', 'EdfProperGcd63', 'EdfSource63', 'EdfWork63'),
    law='Deterministic total splitting; exhaustion occurs exactly at an irreducible leaf, not as a probabilistic failure.',
    cost='Full fallback length 128*(n-1); k leaves imply exactly k-1 splits and k*d=n. Whole-tree gcd-test cap is (n-1)*(136+128*n).')
bundle('P40-06', 'Complete square-free/DDF/EDF multiplicity composition',
    'The actual layered source pipeline composes bucket products, square-free products and layer multiplicities into the original monic polynomial, with pairwise-coprime irreducible outputs.',
    'Nonzero monic canonical inputs and all computed layer/bucket states; the source proves the exact factor degree and multiplicity origins.',
    families('complete-polynomial-proofs', 'PolynomialFactorPipeline63'))
bundle('P40-07', 'Public source factor ordering and exact algebraic multiplicities',
    'Fixed-width ordinal hexadecimal and numeric Python factor ordering agree; actual stable final sort preserves reconstruction and yields exact unique monic factors with their original algebraic multiplicity.',
    'Every nonzero raw word polynomial, including repeated and zero-root factors. Leading scalar is a nonzero unit and output factors are pairwise coprime.',
    families('complete-polynomial-proofs', 'FixedWidthRadixOrder63', 'PolynomialHexOrder63', 'PolynomialFinalSort63', 'PolynomialMultiplicity63'))
bundle('P40-08', 'Complete public source return and accepting postcondition',
    'The actual source computes an accepting full certificate, reconstructs the exact trimmed input, returns every irreducible factor with correct multiplicity and both language orders, and rejects iff the input polynomial is zero.',
    'All raw word lists. Nonzero constants return scalar with empty factors; canonical C# input checking and raw Python trimming are distinguished.',
    families('complete-polynomial-proofs', 'PolynomialPostcondition63'),
    law='Every nonzero input returns a complete verified result; the whole incorrect-or-none event is empty on that intended domain. Zero rejection is specified behavior.',
    boundary='The certificate is computed by the already proved full factorizer, not supplied as a replacement for splitting/search proofs. Native packet interpretation and language runtime are separate.')
bundle('P40a-01', 'Used deterministic irreducibility criterion; actual prime-divisor source loop',
    'Manual stripping/trial division returns every prime divisor of the input degree, and only primes, with strict descent and a finite round bound.',
    'Positive natural degree and its actual computed trial states; zero/constant polynomial branches are handled by the surrounding source guards.',
    families('complete-polynomial-proofs', 'TrialPrimeDivisors63'))
bundle('P40a-02', 'Used Rabin criterion independently derived in Lean, both directions',
    'The exact cached source isIrreducible accepts iff the nonzero monic word polynomial is irreducible. Final Frobenius equality, every prime-divisor quotient gcd and canonical cached remainders have their exact mathematical meaning.',
    'The actual canonical nonzero monic Input and positive-degree branch; constants reject. Prime-divisor coverage and proper-factor degree arithmetic are proved, not hypotheses.',
    families('complete-polynomial-proofs', 'RabinCached63', 'RabinSource63'),
    law='Deterministic iff theorem with zero false classification probability on its source domain.',
    cost='Counted test has at most n iterations/gcd tests and 128*n squarings; exact early rejection and final equality are included.',
    boundary='Publisher metadata/abstract were reviewed, not inaccessible full text. The used criterion is independently derived from finite-field factor-degree theorems; other randomized polynomial construction/root algorithms are outside this route.')
bundle('P40a-03', 'Concrete field and nondegenerate trace prerequisites',
    'The concrete GCM modulus is irreducible by exact polynomial certificates, its field has 2^128 elements, and a nonzero field difference has a detecting power-basis trace coordinate.',
    'The stated concrete reduction polynomial and its checked Frobenius/Bezout data; trace separation requires a nonzero difference.',
    names('GF128Rabin', 'irreducible_of_frobenius_certificates', 'irreducible_of_polynomial_certificates',
        'gcm_modulus_irreducible', 'gcm_field_cardinality', 'trace_power_basis_separates'),
    boundary='This supplies the actual field/trace assumptions used by the complete deterministic fallback. No probabilistic primality or polynomial discovery software is trusted.')

assert len(bundles) == 11
names_needed = sorted({name for row in bundles for name in row['theoremNames']})
assert all(name in checked for name in names_needed), [name for name in names_needed if name not in checked]
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b|^omit\b', re.M)
declarations, declaration_modules = {}, {}
# Search only accepted/pinned Lean sources, never a protected draft.
protected = read(BASE + 'controller-wip.json')['protectedSourceSha256']
needed_families = {name.rsplit('.', 1)[0] for name in names_needed}
for path in sorted(sources):
    if path in protected or not path.endswith('.lean') or Path(path).stem not in {f.rsplit('.',1)[-1] for f in needed_families}:
        continue
    raw = (ROOT / path).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespaces = NAMESPACE.findall(masked)
    if len(namespaces) != 1 or namespaces[0] not in needed_families:
        continue
    assert digest(path) == sources[path]
    for match in THEOREM.finditer(masked):
        name = namespaces[0] + '.' + match.group(1)
        if name not in names_needed:
            continue
        assert name not in declarations, name
        following = boundary.search(masked, match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        declarations[name] = dict(name=name, source=path, sourceSha256=sources[path],
            line=raw.count('\n', 0, match.start()) + 1, exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest(),
            checkedByReceipts=[item['receipt'] for item in checked[name]], axiomDependencies=checked[name][0]['axioms'])
        declaration_modules[name] = path.removeprefix('lean/').removesuffix('.lean').replace('/', '.')
assert set(declarations) == set(names_needed), set(names_needed) - set(declarations)
for row in bundles:
    row['exactDeclarations'] = [declarations[name] for name in row['theoremNames']]

graph = {}


def visit(module):
    if module in graph:
        return
    path = 'lean/' + module.replace('.', '/') + '.lean'
    assert path not in protected and path in sources, path
    assert digest(path) == sources[path], path
    code = without_comments((ROOT / path).read_text(encoding='utf8'))
    assert not re.search(r'\b(?:sorry|admit|axiom)\b', code), path
    graph[module] = [name for name in re.findall(r'^(?:public )?import ([\w.]+)', code, re.M)
        if (ROOT / ('lean/' + name.replace('.', '/') + '.lean')).is_file()]
    for child in graph[module]:
        visit(child)


roots = sorted(set(declaration_modules.values()))
for module in roots:
    visit(module)
selected = {'lean/' + module.replace('.', '/') + '.lean': sources['lean/' + module.replace('.', '/') + '.lean'] for module in sorted(graph)}
assert len(names_needed) == 387
assert set(receipts['docs/benchmarks/complete-polynomial-proofs.json']['theoremNames']) <= set(names_needed)
review = dict(pureMathematicsOnly=True, mathematicalScopeReviewCompleted=True,
    paperIds=['P40','P40a'],resultBundleCount=len(bundles),resultBundles=bundles,
    mappedExactEndpointCount=len(names_needed),theoremNames=names_needed,rootModules=roots,
    importGraph=graph,selectedSourceSha256=selected,
    componentReceipts={path:digest(path) for path in components},
    primaryReview=BASE+'factorization-primary-review.json',primaryReviewSha256=digest(BASE+'factorization-primary-review.json'),
    deterministicFactorizationComplete=True,bothRabinDirectionsComplete=True,
    zeroConstantsAndInseparabilityCovered=True,randomizedSplitterLawIntroduced=False,
    nativeCodeChanged=False,nativeCodeExecuted=False,fullPapersImplementedOrProved=False,
    freshCombinedSourceBuild=False,confirmedNewErrata=[],sourceScopeAccepted=True,
    requiredMathematicalRepairs=[],completeP1=True,completeP2=True,completeR104d2=False)
(ROOT/TARGET).write_text(json.dumps(review,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(papers=2,bundles=len(bundles),exactNames=len(names_needed),localSourceClosure=len(selected),reviewPrepared=True)))

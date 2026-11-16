"""Exact P37-P39 mathematics review; no native protocol imports or execution."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = BASE + 'paper-scope-p37-p39-review.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path): return json.loads((ROOT / path).read_text(encoding='utf8'))
def digest(path): return sha256((ROOT / path).read_bytes()).hexdigest()


components = ['docs/benchmarks/mathematics-first-proofs.json',
    'docs/benchmarks/gcm-paper-legacy-proofs.json',
    'docs/benchmarks/complete-polynomial-proofs.json',
    'docs/benchmarks/packed-binary-window-proofs.json',
    'docs/benchmarks/binary-elimination-proofs.json',
    'docs/benchmarks/affine-solver-proofs.json',
    'docs/benchmarks/gcm-finite-controller-proofs.json',
    'docs/benchmarks/gcm-affine-completion-proofs.json']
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


bundle('P37-01', 'Full version section 2, equations (1)-(3); S10 sections 6.2-6.3',
    'The manual polynomial-bit word arithmetic is the field of size 2^128 with the GCM reduction polynomial; the early-stop multiplier equals the complete 128-step route.',
    'All 128-bit words. Multiplicative inversion requires a nonzero operand; that guard is retained, and zero multiplication is covered.',
    names('GF128Bit', 'multiplyWhile_eq_multiplyFuel', 'multiply_xor_left', 'multiply_xor_right',
        'multiply_zero_left', 'multiply_zero_right') +
    names('GF128Rabin', 'gcm_modulus_irreducible', 'gcm_field_cardinality', 'word_xor_refines_field',
        'word_multiply_refines_field', 'wordToField_bijective', 'word_multiply_assoc', 'word_multiply_comm') +
    names('GF128Power', 'powerLoop_refines_field', 'power_refines_field', 'inverseWord_correct', 'inverseWord_refines_field'))
bundle('P37-02', 'S10 sections 6.2-6.3, Algorithm 1: first transmitted bit is the constant coefficient',
    'Numeric block bit reversal and the manual eight-bit/sixteen-byte loops agree for every block and are inverse bijections. The literal Python/C# reverse-byte folds agree for every byte list.',
    'Every 128-bit numeric block; the literal list agreement is unconditional on list length. Valid field-block use has exactly sixteen bytes.',
    names('GF128Bit', 'fieldToBlock_blockToField', 'blockToField_fieldToBlock', 'first_transmitted_bit_is_constant_coefficient') +
    names('GF128Bytes', 'reverseByteLoop_eq_reverse', 'reverseByBytes_eq_rangeFold', 'reverseByBytes_eq_blockToField',
        'reverseByCSharpByteLoop_eq_blockToField', 'reverseByBytes_eq_fieldToBlock', 'reverseByBytes_involutive') +
    names('GF128Rabin', 'transmittedBlockToField_bijective') + names('GCMLengthExtension', 'source_byte_encoders_agree'),
    boundary='The proof is arithmetic block/byte-loop refinement. It does not verify a Python/C# serializer implementation or silently interchange polynomial-bit and transmitted-bit tag prefixes.')
bundle('P37-03', 'Section 2 block-cipher construction; implemented manual AES-128 specification',
    'Concrete AES-128 byte transformations, column-major inverse rounds, key-schedule length and complete encryption/decryption roundtrip are checked; encryption is injective for every key. The FIPS known-answer pair is separately identified as fixed evidence.',
    'Every sixteen-byte AES-128 key/state for the general transformation/roundtrip theorems. The known-answer theorem is only its named fixed key and plaintext.',
    families('gcm-paper-legacy-proofs', 'AES128'),
    boundary='AES-128 is the manual proof route. This does not prove AES pseudorandomness, the paper ideal-cipher reduction, general block widths, or the optional library AES-192/256 routes.')
bundle('P37-04', 'Section 2 equations (2)-(3); S10 section 6.4 Algorithm 2',
    'The literal manual GHASH recurrence refines field arithmetic and the ascending-coefficient authentication polynomial, with exact append and XOR laws.',
    'Arbitrary field word and finite block lists; zipped XOR identities retain their exact equal-length premise.',
    names('GCMNonceReuse', 'ghashWordsAcc_refines_field', 'ghashWords_refines_field', 'ghashWordsAcc_append',
        'ghashWords_append_singleton', 'polynomialAt_ghashWords', 'ghashWords_xor_step',
        'ghashWordsAcc_xor_zip', 'ghashWords_xor_zip'))
bundle('P37-05', 'S10 section 7.1 Algorithm 4: padding and 64-bit bit-length fields; challenge-65 specialization',
    'Actual partial/full chunking and reverse-byte length words yield the correct fixed length contribution when eight zero bytes extend the half block.',
    'Arbitrary aligned sixteen-byte full blocks and an eight-byte tail; the official 2^17-block old/new lengths and zero AAD are the separately named specialization.',
    names('GCMLengthExtension', 'pad_half_block_extension', 'half_block_length_difference', 'ghash_words_length_block_difference',
        'paddedChunks16_one_tail', 'paddedChunks16_aligned_cons', 'paddedChunks16_full_tail', 'paddedChunks16_zero_extension',
        'source_chunked_length_difference', 'official_length_words', 'official_length_delta', 'official_chunked_length_difference',
        'official_length_byte_shapes', 'official_old_byte_encoding', 'official_new_byte_encoding',
        'official_python_byte_length_difference', 'official_csharp_byte_length_difference'),
    boundary='These are the exact length/padding identities used here, not an all-IV-length GCM implementation or the whole NIST document. The native uses the 96-bit-IV branch; equality of its reused mask remains explicit.')

bundle('P38-01', 'Section 3: repeated-IV common-mask cancellation and known polynomial',
    'Repeated-mask cancellation gives a known word polynomial with the true authentication word as a root, and its Horner evaluator equals field evaluation.',
    'Authentic tags under the same mask and key; the two block lists have equal length for the displayed polynomial construction.',
    names('GCMNonceReuse', 'common_mask_cancels', 'authenticationPolynomialWords_eval', 'authenticationPolynomialWords_true_key_root') +
    names('GF128WordRoot', 'polynomialAt_refines_eval', 'true_key_denote_root'),
    boundary='A same-nonce native construction must supply the same-mask authentication equations. H and this mask are not the AES key; historical variable-IV attacks are outside this used subset.')
bundle('P38-02', 'Section 3 polynomial/gcd candidates; complete factorization implementation extension',
    'Complete scalar/multiplicity factorization contains every field root in a normalized linear factor, and the actual linear-candidate extraction contains the true key.',
    'Every nonzero trimmed coefficient list over the verified field, including roots at zero and repeated/inseparable factors. Zero-polynomial rejection remains a separate guard.',
    names('GF128WordFullFactorization', 'factorWords_correct', 'full_factorization_with_leading') +
    names('GF128WordRoot', 'factorProduct_root_has_leaf', 'monic_root_is_linear', 'monic_linear_factor_extracts_key',
        'true_key_in_factor_words', 'true_key_in_linear_factor', 'true_key_in_linear_candidates'),
    boundary='The exact source factorization and its deterministic splitter/recursion obligations are mapped separately under P40/P40a. No finite expected root count is used as uniqueness.')
bundle('P38-03', 'Section 3: testing additional authentic transcripts',
    'The executable candidate filter retains the authentic key, never returns a different key, and returns some key when the retained candidate is unique.',
    'Authentic reference/other tags under the same mask, complete candidate membership and the explicit uniqueness premise for completion. Without uniqueness the route can return none.',
    names('GF128WordRoot', 'candidateConsistent_true_key', 'selectUniqueConsistent_correct', 'selectUniqueConsistent_sound',
        'recoverKeyFromThree_correct', 'recoverKeyFromThree_sound'),
    boundary='Arbitrary three passive transcripts are not promised to distinguish every candidate. Soundness alone does not close a wrong-or-none guarantee.')
bundle('P38-04', 'Section 3 chosen-message disambiguation; deterministic one-block certificate extension',
    'A distinct chosen one-block pair gives a nonzero equation, unique candidate and total complete factor-and-select result. The manual inverse and 127-step square root compute the exact chosen-pair certificate.',
    'Distinct left/right ciphertext words with common AAD and length, authentic tags under the same mask; any authentic third packet. The general rich-polynomial hybrid retains its nonzero first-equation guard.',
    names('GF128WordRoot', 'oneBlock_consistent_implies_key', 'candidateConsistent_oneBlock_unique', 'oneBlock_difference_nonempty',
        'recoverKeyFromThree_oneBlock_correct', 'recoverKeyFromThree_oneBlock_total',
        'chosenOneBlockCertificate_correct', 'recoverKeyWithCertificate_correct', 'recoverKeyWithChosenPair_correct') +
    names('GF128Power', 'inverseWord_correct') + names('GF128Rabin', 'square_root_correct', 'word_squaring_injective'),
    boundary='Instantiate inverseCorrect with inverseWord(left XOR right): distinct words make this XOR nonzero, and inverseWord_correct supplies the exact required product. No supplied successful inverse or stochastic root disambiguation is needed.')
bundle('P38-05', 'Section 3: new-message tag construction after authentication-subkey recovery',
    'The complete candidate/certificate computation returns a valid forged tag and preserves the specified fresh block list under the reused mask.',
    'Authentic captured packets, equal first-pair length, nonzero polynomial, computed chosen-pair inverse, and newBlocks different from the reference block list. The distinct one-block specialization derives the nonzero guard.',
    names('GCMNonceReuse', 'forgery_mask_reuse') + names('GCM63Forgery', 'forge_authentic', 'forge_fresh', 'attack_accepts', 'attack_accepts_fresh'),
    law='The completed chosen-pair route has an empty whole wrong-or-no-result event on this domain; the arbitrary-passive-transcript route keeps its explicit uniqueness condition.',
    boundary='Freshness is the exact block-list inequality in the theorem. Packet encoding, authenticated-oracle interpretation and any chosen-message capability are explicit native/experimental parent premises.')

bundle('P39-01', 'Sections 3.1-3.4: linearized error polynomial and projected tag coordinates',
    'Manual multiplication and squaring give binary-linear output maps; actual computed candidate vectors and assembled packed equation rows retain that field interpretation.',
    'All word edits and actual candidate states in the verified 128-bit field. The displayed thirty-two-coordinate projection and original row masks are retained.',
    families('gcm-finite-controller-proofs', 'GCM64CandidateBasis', 'GCM64ControllerRows'))
bundle('P39-02', 'Sections 4-5: host packed dependency rows and exact manual elimination prerequisites',
    'Every packed input bit, parity, transpose and row-major dependency index has its literal manual meaning; pivot search, swap/XOR sweeps and source provenance refine binary row operations.',
    'Arbitrary finite binary matrices, bounded unsigned packed inputs with explicit width masking and zero-row filtering; zero rows, zero width and exhausted searches are covered.',
    families('binary-elimination-proofs', 'PackedMatrixSemantics', 'PackedRowConstruction64', 'BinaryRowSpan',
        'BinaryPivotSweep', 'BinaryPivotSearch', 'PackedPivotRefinement'))
bundle('P39-03', 'Sections 4-5 accumulated linear equations; complete source elimination extension',
    'The actual complete column controller has the original coefficient rank, exact RREF prefix/tail and bounded original-row provenance. No RREF/rank certificate is supplied.',
    'All finite bounded coefficient matrices, with pivotable coefficient columns and the displayed input preparation; empty/full ranks and zero columns included.',
    families('binary-elimination-proofs', 'BinaryColumnController', 'BinaryColumnInvariant', 'BinaryColumnRank',
        'PackedColumnController', 'BinaryInputPreparation', 'BinaryControllerWork', 'CompleteBinaryController'),
    cost='Exact source row-operation and visit bounds are retained; these are not field bit complexity or physical runtime bounds.')
bundle('P39-04', 'Sections 4-5 nullspaces and public-rank selection; exact source kernel/output extension',
    'Actual free columns, OR-packed basis extraction and provenance replay give a complete independent original kernel whose generated certificate and shape checks accept.',
    'Arbitrary finite bounded unsigned inputs, all computed pivot/free arrays and their full/empty-kernel cases; no kernel certificate is an input.',
    families('binary-elimination-proofs', 'BinaryFreeColumns', 'PackedFreeVector', 'ComputedBinaryKernel',
        'BinaryProvenanceReplay', 'BinaryKernelCertificate', 'GeneratedBinaryCertificate'))
bundle('P39-05', 'Public rank selection, implemented highest-pivot extension',
    'The unfuelled highest-bit XOR loop terminates; the descending output has the original span/rank and its labelled paired selector retains independent original signatures with exact requested length when rank suffices.',
    'Arbitrary width/input families and valid highest-pivot dictionaries; zero width, dependent inputs and already-full requested counts are retained.',
    families('binary-elimination-proofs', 'HighestBitElimination', 'HighestPivotIndependence', 'HighestPivotReduction',
        'HighestPivotInsertion', 'HighestPivotSourceLoop', 'HighestPivotScan', 'HighestPivotPairedSelector', 'HighestPivotOutput'),
    cost='At most inputCount*width XOR operations in the complete helper, plus the separately displayed finite output scans.')
bundle('P39-06', 'Sections 4-5 forced rows; independent complete computed-window extension',
    'The actual returned paired window has independent public images, and the running Gray XOR accumulator covers a nonzero invisible combination without an assumed identity minor or successful index.',
    'The exact complete computed kernel, source row-major signatures and every admissible candidate state; the seventeen-vector fixed fallback is derived.',
    families('packed-binary-window-proofs', 'PackedBinaryIndependence', 'SelectedPackedWindow', 'SourceSelectedWindow64') +
    families('gcm-finite-controller-proofs', 'GCM64ComputedWindow', 'GCM64VariableWindow'),
    cost='At most 131071 positive Gray indices for the complete seventeen-direction fixed fallback; short optimized windows retain their exact width.')
bundle('P39-07', 'Sections 4-5 informative accepted changes and equation accumulation; independent finite completion',
    'The actual first accepted scan is informative, preserves the true word and strictly decreases the computed kernel dimension. The public rank filter needs no additional observations.',
    'Every correct linear observation function and actual word retained by the current computed equations. True zero and all advancing/nonadvancing search branches are handled by the displayed proofs.',
    families('gcm-finite-controller-proofs', 'FiniteFirstAccepted', 'GCM64ComputedScan', 'GCM64RankRefinement'),
    boundary='Ferguson average forging/information estimates do not prove these source progress properties; the independent deterministic construction does. No new sampling hypothesis is used.')
bundle('P39-08', 'Complete fixed/optimized controller and zero/one-dimensional readout, implementation extension',
    'Both computed drivers return the exact authentication word from the actual empty state. Optimized validation, preferred profile, suffix/full-kernel equality and highest-pivot canonicalization preserve completeness.',
    'Every 128-bit actual word and Correct observation law, including zero. Forced levels 16 through 31 and complete validated fallback are derived from actual candidate states.',
    families('gcm-finite-controller-proofs', 'GCM64TerminalReadout', 'GCM64FiniteController',
        'GCM64OptimizedSelection', 'GCM64OptimizedController'),
    law='The whole wrong-or-none set is empty under the explicit correct-observation interpretation, hence probability zero for every distribution supported there.',
    cost='At most 127 active rounds, 131071 observations per active scan, and 16646018 total observations including the final zero-versus-candidate probe.')
bundle('P39-09', 'Separate challenge-65 affine-length construction, not a verbatim Ferguson algorithm',
    'Actual augmentation, coefficient-only pivoting, contradiction scanning and particular/kernel extraction return exactly all bounded affine solutions, with sound rejection iff unsatisfiable.',
    'All finite coefficient/RHS systems with the exact RHS parity/width preparation; zero, empty, contradictory, redundant, unique and nonunique systems are covered.',
    families('affine-solver-proofs', 'BinaryAffineSemantics', 'PackedAffineInput', 'PackedAffineController',
        'BinaryAffineReadout', 'PackedAffineParticular', 'PackedAffineSolver', 'PackedAffineKernel',
        'PackedAffineComplete', 'PackedAffineWork'),
    cost='Complete visit bounds retain rowCount and columnCount separately; no successful RREF, particular value or nullspace certificate is supplied.')
bundle('P39-10', 'Separate challenge-65 square affine system and byte/chunk provenance',
    'The computed 17*128 square system accepts every target and returns the unique 2176-bit edit. Exact decoding and both manual byte-block routes match the actual old/new length target.',
    'Every seventeen-coordinate/basis-input target; arbitrary aligned full blocks and an eight-byte tail for the source byte-length identity.',
    families('affine-solver-proofs', 'PackedAffineUnique65', 'PackedAffineLength65') +
    names('GCM65CompleteComposition', 'affine_solved', 'affine_bounded', 'affine_equations', 'affine_unique', 'affine_byte_target',
        'lengthLinear_word', 'residualLinear_word', 'affine_residual_linear_zero', 'affine_forced_rows'),
    boundary='All seventeen residual coordinates vanish for every field word. The remaining fifteen are not assumed zero; uniqueness gives no nonzero homogeneous retry directions or affine-acceptance guarantee.')
bundle('P39-11', 'Separate challenge-65 complete same-word fallback and final result selection',
    'The source-shaped optimized recursion retains a nonzero bounded accepted edit without changing its report or counts. The complete affine-query/recovery/final-check/selection returns the correct word and a mathematically fresh accepted result in both affine branches.',
    'Every actual word with Correct and AffineCorrect interpretations; no nonzero-secret, successful scan, successful rank trace, inverse certificate or accepted-affine premise.',
    families('gcm-affine-completion-proofs', 'GCM64RetainedEdit') +
    names('GCM65CompleteComposition', 'extended_length_fresh', 'selectResult_correct', 'solveAt_correct', 'solve_correct',
        'solve_query_count', 'solve_query_cap', 'selected_result_fresh', 'whole_bad_event_empty'),
    law='The complete wrong-or-none/invalid-result set is empty on this domain, including affine rejection and fallback/final-guard failure.',
    cost='Exactly recovery observations+2, at most 16646020 observations. Both extra observations occur even when the affine attempt succeeds.',
    boundary='Mathematical freshness is changed byte length or a nonzero bounded edit. Native packet embedding and correct authentication-oracle interpretation remain the explicit parent handoff.')

assert len(bundles) == 21
names_needed = sorted({name for row in bundles for name in row['theoremNames']})
assert all(name in checked for name in names_needed), [name for name in names_needed if name not in checked]
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b|^omit\b', re.M)
declarations, declaration_modules = {}, {}
# Search only accepted/pinned Lean sources, never a protected draft.
protected = read(BASE + 'controller-wip.json')['protectedSourceSha256']
needed_families = {name.rsplit('.', 1)[0] for name in names_needed}
for path in sorted(sources):
    if path in protected or not path.endswith('.lean'):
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
review = dict(pureMathematicsOnly=True, mathematicalScopeReviewCompleted=True,
    paperIds=['P37', 'P38', 'P39'], resultBundleCount=len(bundles), resultBundles=bundles,
    mappedExactEndpointCount=len(names_needed), theoremNames=names_needed,
    rootModules=roots, importGraph=graph, selectedSourceSha256=selected,
    componentReceipts={path: digest(path) for path in components},
    primaryReview=BASE + 'gcm-primary-review.json', primaryReviewSha256=digest(BASE + 'gcm-primary-review.json'),
    completedRequiredRepairs=['R39-R1', 'R39-R2'], legacySourceNamesChecked=True,
    newPopulationLawIntroduced=False, fullPapersImplementedOrProved=False,
    hostOrOracleMeaningProved=False, universalNativeSecretRecoveryProved=False,
    nativeCodeChanged=False, nativeCodeExecuted=False, freshCombinedSourceBuild=False,
    paperConstructionSecurityReductionProved=False, arbitraryPassiveTranscriptCompletionClaimed=False,
    deterministicCompletionOnExplicitObservationDomain=True,
    primaryErrata={'confirmedNew': [], 'scopeCorrections': [
        'Expected root count is not uniqueness; passive-transcript none remains possible without separation.',
        'The Ferguson memo does not prove our enumerator rank progress; the independent complete source controller does.',
        'The challenge-65 affine construction is separate; a unique affine edit need not authenticate.']})
(ROOT / TARGET).write_text(json.dumps(review, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(papers=3, bundles=len(bundles), exactNames=len(names_needed), localSourceClosure=len(selected), mathematicalReviewPrepared=True)))

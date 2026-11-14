"""Prepare result/signature evidence for the next audit; never certify paper coverage."""
from datetime import UTC, datetime
from hashlib import sha256
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
WORK = ROOT / 'outputs/research/mathematics'
PAPERS = ROOT / 'docs/RESEARCH_PAPERS.md'
known = {}
receipts = ['foundational-paper-source-checkpoint', 'lzss-program-source-checkpoint',
            'compression-beam-component-source-checkpoint', 'compression-suffix-source-checkpoint',
            'compression-recovery-component-source-checkpoint', 'mt-clone-observation-source-checkpoint',
            'integer-newton-source-checkpoint', 'compression-beam-source-checkpoint']
for name in receipts:
    record = json.loads((ROOT / 'docs/benchmarks' / (name + '.json')).read_text(encoding='utf8'))
    assert record['passed'] and not record['completeGoal']
    known.update(record['sourceSha256'])
    known.update(record.get('prerequisiteSourceSha256', {}))

ROWS = [
    ('P1', 'Complete finite CBC byte/block/message search with disambiguation and conservative worst-case query accounting.',
     'Stable exact PKCS#7 validity predicate, known IV, complete byte scan and recovered-suffix invariant. No accidental-padding likelihood assumption.',
     {'PaddingOracleQueryBound': ['confirmed_matches_exact', 'collected_intermediate_exact', 'complete_block_queries_bound', 'cbc_recovery_with_queries']}),
    ('P2', 'Reused stream cancellation, crib transport, transposition and optimal exhaustive byte scoring.',
     'Arbitrary bytes satisfy cancellation. Recovery by language scoring additionally requires the displayed unique-best/candidate specification; no universal plaintext identifiability.',
     {'Solution3_19': ['reused_stream_cancels', 'crib_decrypts_other_record_list', 'estimate_recovers_unique'],
      'Solution3_20': ['transpose_reduces_to_single_byte', 'recover_common_column_if_unique', 'ciphertext_truncation']}),
    ('P3', 'Actual 32-bit recurrence, initialization, inverse tempering, clone prediction and complete finite seed/token scans.',
     'The displayed MT window/initialization revision and seed bounds are explicit. Colliding seeds are retained. Period/equidistribution is not advertised by these endpoints.',
     {'Solution3_21': ['seeded_recurrence', 'advance_retains_history', 'next_output', 'reference_first'],
      'Solution3_23': ['untemper_temper', 'clone_capture', 'clone_predicts_future'],
      'MTCloneObservation': ['observations_are_capture', 'clone_actual_observations', 'clone_predicts_after_observation'],
      'Solution3_22': ['recovered_seed_iff', 'timestamp_search_complete', 'colliding_seeds_both_reported'],
      'Solution3_24': ['every_16bit_seed_searched', 'known_suffix_search_complete', 'recovered_seed_iff_suffix_matches', 'recent_token_detected', 'token_detection_sound']}),
    ('P4', 'Iterated compression, strengthening bytes, alignment and actual SHA-1/MD4 prefix-MAC continuation.',
     'Explicit byte encodings, processed prefix length and alignment. A continuation identity proves neither collision resistance nor MAC unforgeability.',
     {'MerkleDamgard': ['padded_length_aligned', 'continue_blocks', 'blocks_append_aligned', 'forged_bytes_continue'],
      'Solution4_29': ['actual_prefix_mac_extension', 'successful_guess_included', 'returned_forgery_accepted'], 'Solution4_30': ['actual_prefix_mac_extension', 'abc_known_answer']}),
    ('P5', 'Early-exit comparator, exact medians, complete adaptive prefix recovery and mathematical noise/failure accounting.',
     'Ideal comparator laws are deterministic. Statistical claims retain their precise source-distribution/noise and coupling premises; they are not universal HTTP scheduling claims. No literal multi-day SHA transcript is required.',
     {'Solution4_31': ['full_prefix_iff_equal', 'ideal_recovery_verified', 'sha1_tag_ideal_query_cap'],
      'Solution4_32': ['median_sort_routes_agree', 'bounded_medians_recover', 'one_attempt_total_under_gap'],
      'Timing32SourceWideBudget': ['source_wide_score_or_rejection_lt_2pow_128', 'source_wide_operational_failure_lt_2pow_128'],
      'Timing32SourceHost': ['source_host_good_decision', 'source_host_failure_lt_2pow_128']}),
    ('P6', 'Modular exponentiation agreement and all selected malicious public-value/generator parity cases.',
     'Modulus and exponent preconditions remain visible, including positive exponent for a zero shared secret. No discrete-log hardness theorem is inferred.',
     {'Solution5_33': ['agreement', 'shared_exponent'], 'Solution5_34': ['both_participants_zero', 'validation_rejects_modulus', 'positive_exponent_is_necessary'],
      'Solution5_35': ['minus_one_even', 'minus_one_odd', 'negotiated_one', 'negotiated_modulus', 'all_parity_cases']}),
    ('P7', 'Exact-order elements, complete residue scan, generalized CRT and bounded-secret recovery.',
     'The actual tag-separation or ideal-tag law is explicit. HMAC pseudorandomness and protected host interpretation remain delegated. Mathematical generalized-CRT compatibility and positive modulus are required.',
     {'Solution8_57': ['host_element_exact_order', 'complete_recovery', 'uniform_tag_collision_budget', 'forced_element_is_invalid', 'accepted_prime_order_candidate'],
      'SubgroupArithmetic57': ['inverse_correct', 'inverse_rejects_non_coprime'],
      'SubgroupCrt57': ['step_rejects_conflict', 'step_none_iff_conflict', 'run_recovers_actual'],
      'SubgroupSource57': ['scan_eq_model', 'scan_completes_with_cost'],
      'SubgroupPlan57': ['computed_seed_exact_order', 'official_plan_comparison_budget']}),
    ('P8', 'SRP honest agreement, exact integer encoding, zero-key algebra and complete dictionary inclusion/matching.',
     'Exact challenge encoding, positive exponent and dictionary inclusion remain explicit. Transcript collisions are retained; these results are not a full PAKE security proof.',
     {'Solution5_36': ['agreement', 'decode_encode_integer', 'concrete_proof_agreement'],
      'Solution5_37': ['concrete_password_free_proof', 'hardened_rejects_multiples'],
      'Solution5_38': ['correct_guess_reconstructs', 'concrete_password_found', 'concrete_returned_matches', 'collisions_retained']}),
    ('P9', 'Two-prime RSA correctness for all residues, computed exponent inverse and fixed-width byte encodings.',
     'Distinct prime factors and invertibility/exponent conditions are mathematical premises. Nonunit messages are included. Native probable-prime budgets need separate whole-challenge allocation.',
     {'RSAProductPrime': ['rsa_all_residues', 'computed_inverse_relation', 'computed_rsa_roundtrip', 'encode_fixed_value', 'encode_fixed_length'],
      'ModularArithmetic': ['product_power'], 'Solution6_41': ['blinded_decryption', 'inverse_unblinds', 'recover']}),
    ('P10', 'Pairwise CRT residues/uniqueness, bounded exact cube and exponent-three broadcast recovery.',
     'Pairwise coprimality, message bound and reduction modulo the product precede the integer root. Broader Coppersmith/related-message algorithms are not credited.',
     {'Solution5_40': ['crt_residues', 'crt_bounded', 'reconstruct', 'message_cube_bounded', 'recover_broadcast', 'official_reduction_erratum'],
      'IntegerNewtonRoot': ['compute_bounds', 'cube_route_agrees'],
      'IntegerNewtonBroadcast': ['recover_broadcast_newton']}),
    ('P11', 'General rounded-cube window and concrete digest/encoded-block geometry, lax acceptance and strict rejection.',
     'The concrete published message/digest and exact lax/strict predicates are used. This is not a statement about every ASN.1 parser or a replacement for the general cube-window result.',
     {'Solution6_42': ['strict_rejects_garbage', 'ceiling_cube_above', 'cube_forgery_window'],
      'SignatureForgeryConcrete': ['hi_mom_sha1', 'header_from_sha1', 'strict_from_sha1', 'candidate_geometry', 'concrete_prefix_accepted', 'concrete_strict_rejected'],
      'IntegerNewtonRoot': ['ceiling_bounds', 'ceiling_le_iff', 'ceiling_eq_of_bounds'],
      'SignatureCubeConstruction': ['computed_candidate', 'computed_candidate_in_range', 'constructed_prefix_accepted', 'constructed_strict_rejected']}),
    ('P12', 'Bad-generator and magic-signature identities, inverse/exponent conditions and the zero-exponent exception.',
     'Include g=0, g=p+1, valid exponent ranges and modular inverse conditions. The zero-generator signature is not universal when its first exponent is zero.',
     {'Solution6_45': ['zero_generator_verifier', 'magic_signature_equation', 'magic_verification_exponent', 'zero_exponent_exception', 'zero_rejected', 'one_rejected', 'p_plus_one_rejected'],
      'DSAConcrete45': ['zero_hello_accepted', 'zero_goodbye_accepted', 'zero_not_universal', 'magic_any_hash']}),
    ('P13', 'Inclusive interval/ceiling algebra, all source search/refinement/merge phases, exact query accounting and certified concrete RSA completion.',
     'Generic finite source-execution/certificate premises remain visible. Concrete completion is fixture-specific; no universal 2,000,000-query completion law is inferred. Initial blinding and inverse unblinding use explicit unit conditions.',
     {'PaddingIntervals': ['ceiling_division', 'refinement_exact', 'quotient_bounds', 'bounded_multiplier_search'],
      'PaddingOracleHostRefine': ['rawRefine_exact'], 'PaddingOracleHostMerge': ['refine_exact', 'refine_represents'],
      'PaddingOracleSourceTrace': ['source_execution_recovers', 'trace_query_accounting', 'completed_trace_recovers'],
      'PaddingOracleRsa47': ['fixture_attack_completes'], 'PaddingOracleRsa48': ['fixture_attack_completes_certified', 'fixture_unblinds'],
      'Solution6_47': ['conforming_initial_interval'],
      'Solution6_48': ['remove_initial_blinding', 'convex_hull_includes_false_candidate'],
      'PaddingOracleHistory': ['initial_represents', 'advance_represents', 'singleton_representation_recovers']}),
    ('P14', 'Full actual-AES CBC-MAC chaining, variable-IV compensation, fixed-IV splice and chosen-state bridge.',
     'Explicit message/IV domains; concrete tag/bridge bytes are fixture evidence. Parser/browser acceptance remains a separate interpretation and no fixed-length PRF theorem is contradicted.',
     {'Solution7_49': ['foldMac_append', 'length_extension_reuses_tag'],
      'CBCMACFull': ['variable_iv_full_forgery', 'fixed_zero_iv_forgery', 'chosen_prefix_collision'],
      'CBCMACConcrete50': ['original_source_bytes', 'official_tag', 'chosen_prefix_tag', 'bridge_bytes', 'forged_tag']}),
    ('P15', 'The actual greedy manual LZSS program, overlapping decode, full score/ordered beam semantics and certified both-channel recovery.',
     'General codec and certificate results keep their parameters. Unconditional concrete recovery uses the exact 44-byte teaching domain, request, alphabet, alignment bytes and cap eight; arbitrary inputs may tie or reject. zlib remains a separate reference compressor.',
     {'LZSSCache': ['cache_range_exact', 'cache_complete'],
      'LZSSMatch': ['match_length_maximal'],
      'LZSSProgram': ['best_longest_match', 'best_first_maximum', 'complete_input_consumption', 'actual_compressed_length'],
      'LZSSDecoder': ['copy_back_prefix', 'decode_match_rejected_iff', 'generated_tokens_lossless'],
      'LZSSWire': ['decompress_compress', 'odd_stream_rejected'],
      'LZSSInterfaces': ['native_compress_roundtrip', 'shifted_key_eq_packed', 'cache_oldest_first'],
      'CompressionMinima': ['collector_matches_reference'],
      'CompressionRank': ['reference_membership_at_first', 'ninth_tied_candidate_lost', 'first_eight_tied_candidates'],
      'CompressionScore': ['score_routes_agree', 'score_width'],
      'CompressionBeam': ['recover_rejects_empty', 'recover_rejects_tie', 'checked_trace_prefixes', 'certificate_recovers'],
      'CompressionLengthModel': ['actual_cbc_length', 'actual_stream_length', 'actual_query_cap'],
      'CompressionFinalRecovery': ['every_prefix', 'complete_certificate_accepted', 'both_length_channels_recover', 'reference_scores_recover', 'wrong_or_none_impossible']}),
]
papers = PAPERS.read_text(encoding='utf8')
rows, pins, all_names = [], {}, []


def declaration(source, endpoint):
    start, = re.finditer(r'^theorem ' + re.escape(endpoint) + r'\b', source, re.M)
    body = source[start.start():]
    for assignment in re.finditer(r':=', body):
        line_start = body.rfind('\n', 0, assignment.start()) + 1
        line_prefix = body[line_start:assignment.start()]
        if re.match(r'\s*let\b', line_prefix):
            continue
        statement = body[:assignment.start()].rstrip()
        assert not re.search(r'\blet\s+\w+\s*$', statement), endpoint
        return statement
    raise AssertionError(('No outer proof assignment', endpoint))


for paper_id, claim, domain, modules in ROWS:
    scope, = re.findall(r'^### ' + paper_id + r' [^\n]*\n.*?(?=^### |^## |\Z)', papers, re.M | re.S)
    anchors = []
    for module, endpoints in modules.items():
        path = 'lean/' + module + '.lean'
        source = (ROOT / path).read_text(encoding='utf8')
        actual = sha256((ROOT / path).read_bytes()).hexdigest()
        assert known[path] == actual, path
        pins[path] = actual
        namespace, = re.findall(r'^namespace (\S+)', source, re.M)
        for endpoint in endpoints:
            statement = declaration(source, endpoint)
            name = namespace + '.' + endpoint
            all_names.append(name)
            anchors.append(dict(name=name, source=path, sourceSha256=actual,
                                exactDeclaration=statement, declarationSha256=sha256(statement.encode('utf8')).hexdigest()))
    rows.append(dict(paperId=paper_id, resultToAudit=claim, domainAndBoundary=domain,
        scopeTextSha256=sha256(scope.encode('utf8')).hexdigest(), primaryUrls=re.findall(r'https?://[^\s)]+',scope),
        candidateEndpoints=anchors, paperCoverageAccepted=False, completeChallenge=False))
    if paper_id == 'P3':
        rows[-1]['primaryVersionReview'] = dict(
            reviewedOn='2026-11-14', scalarInitializationRevision='2002-01-26',
            authorAnnouncement='https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/emt19937ar.html',
            authorReferenceSource='https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/CODES/mt19937ar.c',
            referenceLocations=['init_genrand, lines 49-62', 'genrand_int32, lines 92-125'],
            matchedMathematicalParameters=dict(wordBits=32, stateWords=624, offset=397,
                initializationMultiplier=1812433253, initializationShift=30,
                twistConstant='0x9908b0df', upperMask='0x80000000', lowerMask='0x7fffffff',
                temperingShifts=[11,7,15,18], temperingMasks=['0x9d2c5680','0xefc60000']),
            revisionClassification='Author-published initialization improvement, distinct from the 1998 paper; not a newly established paper erratum.',
            requiredDomain='Scalar 32-bit initialization and integer output. Array seeding, floating output and period/equidistribution proofs are outside this scoped result.',
            mathematicalObservationBridgeReceipt='docs/benchmarks/mt-clone-observation-source-checkpoint.json',
            nativeImplementationRevisionAuditAccepted=False)
assert len(rows) == 15 and len(all_names) == len(set(all_names))
target = WORK / 'paper-scope-p1-p15-result-draft.json'
target.write_text(json.dumps(dict(recordedAtUtc=datetime.now(UTC).isoformat(), draftOnly=True,
    sourceDeclarationsMatchedToFreshComponentPins=True, paperCoverageAccepted=False,
    preparationWhile='R10.4a2 is closed; review the full P1-P15 result, route, domain and primary-source correspondence.',
    rows=rows, paperIds=[row['paperId'] for row in rows], candidateTheoremNames=all_names,
    sourceSha256=pins, pendingPaper=None,
    remainingAcceptanceChecks=['Primary-result and manual-route correspondence review',
        'Every required result/domain and erratum disposition', 'Exact-name standard-axiom query',
        'Complete P15 receipt', 'Validated fifteen-ID manifest'],
    protectedFilesReadOrExecuted=False, completeR104a=False, completeGoal=False),indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(draftPaperIds=len(rows), candidateNames=len(all_names), sourceFiles=len(pins), paperCoverageAccepted=False)))

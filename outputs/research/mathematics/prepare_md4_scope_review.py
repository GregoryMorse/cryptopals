"""Register the manually reviewed P19-P20 result matrix; never run challenge code."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = BASE + 'paper-scope-p19-p20-review.json'
COMPONENTS = ['md4-paper', 'md4-paper-extensions', 'md4-paper124', 'md4-full-work',
              'md4-step-work', 'md4-d5-work', 'md4-c5-work', 'md4-b5-work', 'md4-late-work',
              'md4-verifier-work', 'md4-complete-schedule', 'md4-paper-laws']
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


def digest(path):
    return sha256((ROOT / path).read_bytes()).hexdigest()


known, checked_names, components = {}, {}, {}
for component in COMPONENTS:
    path = 'docs/benchmarks/' + component + '-source-checkpoint.json'
    data = components[path] = read(path)
    assert data['passed'] and not data['completeGoal']
    for source, expected in (data['sourceSha256'] | data.get('prerequisiteSourceSha256', {})).items():
        assert source not in known or known[source] == expected
        assert digest(source) == expected, source
        known[source] = expected
    for name, axioms in data['axiomDependencies'].items():
        checked_names.setdefault(name, []).append(dict(receipt=path, axioms=axioms))
assert len(checked_names) == 2817

# Masking preserves character offsets/newlines. Keep the whole declaration
# block, including proof, so a let-binding in a theorem type cannot be
# mistaken for the theorem's body delimiter.
declarations = {}
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b', re.M)
for path in known:
    if Path(path).stem.startswith('Audit'):
        continue
    raw = (ROOT / path).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespaces = NAMESPACE.findall(masked)
    assert len(namespaces) == 1, path
    namespace = namespaces[0]
    for match in THEOREM.finditer(masked):
        name = namespace + '.' + match.group(1)
        if name not in checked_names:
            continue
        following = boundary.search(masked, match.end())
        end = following.start() if following else len(raw)
        block = raw[match.start():end].rstrip()
        assert name not in declarations, name
        declarations[name] = dict(name=name, source=path, sourceSha256=known[path],
            line=raw.count('\n', 0, match.start()) + 1, exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest(),
            checkedByReceipts=[entry['receipt'] for entry in checked_names[name]])
assert set(declarations) == set(checked_names)

bundles = []


def bundle(identifier, paper, locations, claim, domain, endpoints, *,
           law='Deterministic finite word/bit mathematics; no sampling premise.',
           cost='Word/bit algebra or source correspondence; no machine-instruction price.',
           boundary='Guarded local results retain every hypothesis; source reachability is a separate general theorem.'):
    names = ['Cryptopals.' + name for name in endpoints]
    assert len(names) == len(set(names)) and all(name in declarations for name in names), (identifier, names)
    bundles.append(dict(id=identifier, paperId=paper, primaryLocations=locations, claim=claim,
        domain=domain, law=law, costUnits=cost, boundary=boundary, theoremNames=names,
        exactDeclarations=[declarations[name] for name in names]))


bundle('P19-01', 'P19', ['Wang 2.1, 3; MD4 message differential'],
    'The manual little-endian word encoding reparses exactly and the two published pairs use the specified three-word modular differential.',
    'Sixteen 32-bit words, 64 encoded bytes, and the exact published example word lists; BitVec arithmetic is modulo 2^32.',
    ['MD4WordEncoding55.words_message_block', 'MD4SourceByteBridge55.encode_decode',
     'MD4Collision.wang_right_is_challenge_differential', 'MD4Collision.naito_right_is_challenge_differential'])
bundle('P19-02', 'P19', ['Wang 4, Tables 5-6; Naito missing-condition correction'],
    'The corrected 124-condition path implies a distinct ordinary padded MD4 collision, without the two modifier-only a5 shields.',
    'Every sixteen-word block satisfying the 122 transcribed conditions and the two Naito corrections; the path is inhabited.',
    ['MD4PaperTable55.printed_count', 'MD4Paper124Path55.conditions_count',
     'MD4Paper124Path55.modifier_shields_absent', 'MD4Paper124Path55.corrected_path_inhabited',
     'MD4Paper124Collision55.corrected_paper_collision'],
    boundary='The uncorrected printed 122 conditions are not asserted sufficient; the old 126-condition implementation implication is not substituted here.')
bundle('P19-03', 'P19', ['Wang 4.1-4.2, Tables 1-2; Naito chapter 3.1'],
    'Backward first-round word solving realizes all sixteen target outputs; changing an early word and restoring four outputs rejoins the state and preserves later first-round steps.',
    'Arbitrary initial MD4 state and target words, valid first-round indices and the stated repair offset bounds.',
    ['MD4ModificationCore.force_first_round_all_sixteen_targets',
     'MD4ModificationCore.force_first_round_actual_foldl_targets',
     'MD4GeneralRepair55.modify_and_repair_rejoins',
     'MD4GeneralRepair55.modify_and_repair_preserves_later_first_round'])
bundle('P19-04', 'P19', ['Wang Table 3, H versus H*'],
    'The printed Wang pair is distinct and has both the recorded unpadded compression state and equal ordinary padded digests.',
    'The exact paper word lists, serialized little-endian with the handwritten MD4 compression and padding functions.',
    ['MD4Collision.wang_messages_are_distinct', 'MD4Collision.wang_paper_compression_state',
     'MD4Collision.wang_paper_collision'], boundary='These examples supplement, and do not replace, the general corrected-path theorem.')
bundle('P19-05', 'P19', ['Wang success/work claims; Naito Japanese 4.3 and chapter 4.3'],
    'The independent fair-bit model has 21 successes among 1024 outcomes; its historical 7/8 and 3/4 factors and the conditional 4282-check tail are explicit.',
    'The stated ten-fair-bit finite model and any probability-measure failure-prefix process satisfying the displayed 1003/1024 contraction.',
    ['MD4Probability55.c5_repair_seven_of_eight', 'MD4Probability55.c6_repair_three_of_four',
     'MD4Probability55.wang_model_21_of_1024', 'MD4PaperTrialLaws55.wang_conditional_4282'],
    law='Fair-bit counting is proved for the finite model; applying 1003/1024 at every actual failure prefix is an explicit unproved sampling hypothesis.',
    cost='Probability mass, finite outcome counts and 4282 complete checks; no empirical population or runtime claim.',
    boundary='Neither the published success range nor marginal bit frequencies establish the adaptive contraction for a corrected guarded generator.')
bundle('P19-06', 'P19', ['Wang Table 2 row 10; Table 5 comparison'],
    'The d3/m9 first-round rotation is seven, correcting the eleven printed in Table 2.',
    'The literal manual MD4 shift schedule at round zero, zero-based step nine; both reviewed Wang PDF copies exhibit the discrepancy.',
    ['MD4Collision.wang_table2_step10_shift'], boundary='This is a confirmed local table error, not a claim that every printed recipe is correct without Naito corrections.')

bundle('P20-01', 'P20', ['English 2.1 Tables 1-2; Japanese 4.2 Tables 5-6; chapter 4.2 Tables 5-6'],
    'Naito adds a6,30=0 and b4,32=c4,32; majority independence explains the latter and the corrected full path proves collision sufficiency.',
    'The local Boolean majority inputs and arbitrary word blocks satisfying the complete corrected 124-condition path.',
    ['MD4Probability55.majority_independent_iff', 'MD4Paper124Path55.conditions_count',
     'MD4Paper124Collision55.corrected_paper_collision'],
    boundary='Credit Naito for discovering the missing conditions. A sufficiency theorem is not mislabelled an independent proof that each condition is globally necessary.')
bundle('P20-02', 'P20', ['Japanese combined Table 1; chapter appendix Table 9; Wang Table 1'],
    'The ordered a5 corrections reach their targets and preserve the prepared first-round state, including the added shields needed by later modifications.',
    'Prepared first-round blocks with the declared selector/core guards; source initialization establishes those guards for every initial block.',
    ['MD4A5FullLoop55.run_a5_meets_all_targets', 'MD4A5FullLoop55.run_a5_preserves_first_round',
     'MD4FirstMiddleTail55.full_first_round_guards', 'MD4FirstMiddleTail55.exact_first_round_then_a5_d5_c5'])
bundle('P20-03', 'P20', ['Japanese Table 2; chapter Tables 2, 10; English 2.2 interference discussion'],
    'The special d5,19 correction uses the signed m1 edit and compensations, rejoins the first round and attains its target under the actual selector guards.',
    'Arbitrary blocks satisfying the explicit d1/a1/b0/c1 selector guards; source transport proves readiness along the full initial pipeline.',
    ['MD4D5M1Correction55.correction_meets_d5_bit18_of_guards',
     'MD4D5M1Correction55.correction_rejoins_first_round_of_guards',
     'MD4D5HighLoop55.prepared_complete_d5_loop_meets_targets'])
bundle('P20-04', 'P20', ['Japanese combined Table 1 d5 family; chapter appendix Table 11'],
    'The complete high-d5 loop reaches the actual required positions 26,27,29,32, preserves a5 and the first round, and retains the special d5,19 target.',
    'The highPosition predicate and prepared selector domain; all listed A5 edits and their guard preservation are explicit.',
    ['MD4D5HighLoop55.high_loop_meets_high_targets', 'MD4D5HighLoop55.complete_d5_loop_preserves_a5',
     'MD4D5HighLoop55.complete_d5_loop_preserves_first_round', 'MD4D5HighLoop55.complete_d5_loop_meets_targets'],
    boundary='The inconsistent extracted Table 11 target list is a transcription/layout question; the proved targets come from the actual corrected path.')
bundle('P20-05', 'P20', ['English Table 3 and inverse-m6 discussion; Japanese combined Table 1; chapter Tables 1, 12'],
    'The inverse-m6 fallback restores c2 even without the a2=b1 selector equality, rejoins the state and sets c5 bits 26/27; the ordered low branches transport their guards.',
    'Arbitrary words/blocks satisfying the explicitly retained d2, c2 and b2 guards, plus the stated ordered-stage readiness conditions.',
    ['MD4C5M6Fallback55.correction_c2_replayed', 'MD4C5M6Fallback55.correction_rejoins_first_round',
     'MD4C5M6Fallback55.correction_meets_c5_bit25', 'MD4C5M6Fallback55.correction_meets_c5_bit26',
     'MD4C5LowLoop55.initially_ready_low_branches_succeed'])
bundle('P20-06', 'P20', ['English c5,29 discussion; Japanese Table 4; chapter Tables 4, 13'],
    'Toggling d2 alone breaks its existing equality; the guarded m14 replacement instead flips the c5,29 target while preserving b4, a5 and d5.',
    'The Boolean interference condition and every word block satisfying the exact m14 preparation guards; the trace is a full word result.',
    ['MD4Probability55.toggled_equal_bit_breaks_condition', 'MD4C5Bit29Correction55.correction_trace',
     'MD4C5Bit29Correction55.correction_meets_c5_bit29'])
bundle('P20-07', 'P20', ['Japanese combined Table 1 c5,30; chapter appendix Table 14'],
    'The signed m8 correction attains c5,30, rejoins the first round and preserves all earlier second-round outputs through d5.',
    'The concrete signed correction and its source-prepared guard domain; indices in the proof are zero based.',
    ['MD4C5M8Loop55.correct29_meets_target', 'MD4C5M8Loop55.correct29_rejoins_first_round',
     'MD4C5M8Loop55.correct29_preserves_through_d5'])
bundle('P20-08', 'P20', ['Japanese Table 3 and combined c5,31 entry; chapter Tables 3, 15'],
    'The auxiliary c5,31 correction prepares the carry into c5,32; the guarded m14 carry correction reaches c5,32 and preserves the earlier targets.',
    'The literal selector, shield and carry-readiness predicates; ordered source transport establishes the ready domain.',
    ['MD4C5M8Loop55.correct30_sets_bit', 'MD4C5M14Tail55.signed_tail_prepares_table3',
     'MD4C5Bit32Correction55.correction_trace', 'MD4C5Bit32Correction55.correction_meets_c5_bit32',
     'MD4C5M14Tail55.signed_tail_then_checked31_accepts'],
    boundary='The auxiliary bit is a modifier guard, not a new sufficient-path condition. Higher carry behavior is covered by the word-level trace, not a Boolean argument alone.')
bundle('P20-09', 'P20', ['Japanese combined Table 1 b5 family; chapter appendix Table 16'],
    'The b5,29 and b5,32 edits reach their targets and preserve the already corrected c5 state; high correction retains the lower target bits.',
    'All blocks satisfying the local c3/b3/a4/d4 selector guards used by the corrected source branches.',
    ['MD4B5Ordered55.correction28_meets_target', 'MD4B5Ordered55.correction31_meets_target',
     'MD4B5Ordered55.correction31_preserves_lower_bits', 'MD4B5Ordered55.run_b5_preserves_through_c5'])
bundle('P20-10', 'P20', ['Japanese combined Table 1 b5,30; chapter appendix Table 17'],
    'The b5,30 edit preserves the b5,29 target and high-branch readiness; all three ordered b5 branches are reachable from the actual source and meet their targets.',
    'The exact ready predicates and source-through-c5 state, retaining the three source branch order and all earlier c5 targets.',
    ['MD4B5Ordered55.correction29_meets_target', 'MD4B5Ordered55.correction29_preserves_bit28_target',
     'MD4B5Ordered55.correct29_checked_preserves_high_guard',
     'MD4ExecutableSource55.source_program_succeeds_with_path_and_shields'])
bundle('P20-11', 'P20', ['Japanese combined Table 1 a6; chapter appendix Table 18'],
    'The signed/skipped repair reaches a6 positions 29,30,32 in order while preserving the prepared first round and earlier second-round state.',
    'The b1 shield domain for the signed correction; source transport establishes all three shields for every initialized block.',
    ['MD4A6Ordered55.signed_candidate_meets_target', 'MD4A6Ordered55.ready_run_a6',
     'MD4ExecutableSource55.source_program_succeeds_with_path_and_shields'])
bundle('P20-12', 'P20', ['English Table 4; Japanese combined Table 1 d6; chapter appendix Table 19'],
    'The d6,29 signed/skipped repair attains its target while preserving a6 targets and the prepared earlier states; the actual source reaches that guarded branch.',
    'The exact b2 shield and source-stage domain, with full word repairs rather than only the selected-bit identity.',
    ['MD4D6Ordered55.signed_candidate_meets_d6_target', 'MD4D6Ordered55.checked_preserves_a6_targets',
     'MD4D6Ordered55.ready_run_d6', 'MD4ExecutableSource55.source_program_succeeds_with_path_and_shields'])
bundle('P20-13', 'P20', ['Japanese combined Table 1 c6 low; chapter appendix Table 20'],
    'Both low-c6 signed/skipped repairs attain their target relations, preserve the earlier targets and agree with the actual host branches on their shield domain.',
    'The two exact shield predicates and ordered low-c6 stage, including the proof that the first edit retains the later shield.',
    ['MD4C6Ordered55.signed_candidate_meets_target', 'MD4C6Ordered55.ready_run_c6_low_stages',
     'MD4C6Ordered55.checked_run_eq_host_of_shields'])
bundle('P20-14', 'P20', ['Japanese combined Table 1 c6 high; chapter appendix Table 21'],
    'The final three-word c6,32 correction flips the high target and preserves the first round and all earlier second-round states through d6.',
    'The local d2=a2, c2 and b2 guards and the actual ready high-c6 branch; this is the final appendix recipe, not omitted as a minor case.',
    ['MD4C6Bit32Correction55.special_correction_meets_c6_bit32',
     'MD4C6Bit32Correction55.special_correction_preserves_first_round',
     'MD4C6Bit32Correction55.special_correction_preserves_through_d6',
     'MD4C6HighOrdered55.ready_run_c6_high'])
bundle('P20-15', 'P20', ['Japanese/ICISC complete round-one/two preparation; all appendix families'],
    'The actual source-ordered preparation returns a block with the early path and free-mask shields for every initial block; complete supported preparation prices are proved.',
    'Every sixteen-word initial block and the actual sequence of guarded/unguarded host stages; no random success or caller readiness premise.',
    ['MD4ExecutableSource55.source_program_succeeds_with_path_and_shields',
     'MD4NaitoSourceShield55.source_prepared_has_path_and_free_shields',
     'MD4PreparationWork55.result_and_prices', 'MD4PreparationWork55.executable_result'],
    cost='At most 4352 forward plus 88 inverse word steps; byte/bit/array/control operations are separate units.')
bundle('P20-16', 'P20', ['English 2.3; Japanese/chapter 5 and Table 7'],
    'The complete nineteen-bit mask and all selected submasks preserve the first-round rejoin and earlier second-round states under the corrected choice-function shields.',
    'All admissible submasks and the explicit c3=d3, a4=0, d4=1 bitwise guards; source preparation supplies them.',
    ['MD4NaitoThird55.free_mask_has_nineteen_bits', 'MD4NaitoThird55.selected_free_bits_exact_mask',
     'MD4NaitoThird55.naito_candidate_preserves_first_round',
     'MD4NaitoThird55.naito_candidate_preserves_through_c6',
     'MD4ExecutableSource55.source_program_succeeds_with_path_and_shields'])
bundle('P20-17', 'P20', ['Shortcut incremental and cached/reset selector construction'],
    'Signed incremental m11 changes equal the direct inverse-mask construction, the cached second-round prefix is sound and the reset-based search has its exact complete-exhaustion semantics.',
    'Every selected-bit sequence, including repetitions; cached-prefix equivalence retains the proved first-round rejoin premise.',
    ['MD4NaitoThird55.incremental_word_eq_inverse', 'MD4NaitoThird55.naito_incremental_candidate_eq_direct',
     'MD4HostSelector55.cached_second_round_eq_full', 'MD4HostSelector55.restore_trial',
     'MD4HostSelector55.host_scan_exhausts_iff'],
    boundary='Enumerating related masks does not establish independent or uniformly distributed tail bits. No optimized eight-step implementation average is asserted here.')
bundle('P20-18', 'P20', ['English Table 5; Japanese/chapter Table 8'],
    'The published Naito pair has its specified differential, distinct messages, recorded compression state and equal ordinary padded MD4 digests; an independently generated source fixture is also verified.',
    'The literal paper words and manual little-endian encoding, with compression state kept separate from the full padded digest.',
    ['MD4Collision.naito_messages_are_distinct', 'MD4Collision.naito_paper_compression_state',
     'MD4Collision.naito_paper_collision', 'MD4Generated55.generated_fixture_collision'],
    boundary='The shield-augmented source need not choose the same modified output as the paper. The printed pair is verified separately; the general source theorem covers every starting block.')
bundle('P20-19', 'P20', ['Quarter-success, related-candidate and repetition claims'],
    'Uniform prepared-output counts imply quarter early success, and the explicit adaptive contraction gives the 309-check and full 2^19-check probability bounds.',
    'The multiplicity-preserving source population or any probability-measure failure-prefix process satisfying the exact stated history-wise bound.',
    ['MD4WangReliabilityModel55.uniform_source_gives_quarter',
     'MD4Probability55.naito_two_remaining_bits_one_of_four',
     'MD4PaperTrialLaws55.naito_conditional_309', 'MD4PaperTrialLaws55.naito_conditional_inner'],
    law='Prepared-population uniformity and the 3/4 contraction are explicit premises. Neither is derived from marginal empirical observations or mask enumeration.',
    cost='Probability mass and complete candidate checks, including the initial candidate; no hidden IID assumption.')
bundle('P20-20', 'P20', ['Chapter 5.2, 6; Japanese expected-trial/work discussion'],
    'The finite weighted tail identity gives expected additional modifications at most three; an explicit affine work model gives expected work at most 111+overhead and the strict three-hash criterion.',
    'Every finite nonnegative normalized distribution and capped additional-trial count satisfying the conditional tail law, plus the separately stated affine price bound.',
    ['MD4PaperTrialLaws55.weighted_count_tail_sum', 'MD4PaperTrialLaws55.weighted_expected_extra_bound',
     'MD4PaperTrialLaws55.weighted_expected_work_bound', 'MD4PaperTrialLaws55.weighted_expected_work_less_three',
     'MD4PaperCorrections55.complete_paper_ledger'],
    law='The 3/4 history-wise contraction is assumed; the extra-count expectation is proved rather than assumed. The eight-step affine price and overhead limit are separate explicit model premises.',
    cost='Nominal paper step equivalents: 87+8*additionalTrials+overhead; strict three times 48 requires overhead below 33.',
    boundary='This is conditional paper-model arithmetic, not the actual uncached implementation average or a proof of its unspecified overhead.')
bundle('P20-21', 'P20', ['Complete verified source, bounded outer search and deterministic completion'],
    'Every finite input list yields a counted distinct padded-digest collision and the whole wrong-or-no-result event is empty, including computed zero-input completion.',
    'The actual algorithmically refined mathematical host/source and all finite starting-block lists; no population-law or success-rate premise.',
    ['MD4HostComplete55.complete_counted_collision', 'MD4HostComplete55.engineering_failure_bound',
     'MD4CompleteSchedule55.complete_correct_with_work', 'MD4CompleteSchedule55.failure_event_empty'],
    cost='Complete supported unit-word-step budget, including all failed attempts and fallback; not AST/compiler or physical-runtime verification.',
    boundary='The fallback runs the same modifier on a zero input; it does not return a stored collision. Native/runtime interpretation stays in the delegated ledger.')
bundle('P20-22', 'P20', ['Actual selector/attempt work versus nominal paper ledger'],
    'Source-shaped counters derive all selector prices and compose preparation, verifier, failed trials, outer attempts and fallback into the complete finite budget.',
    'Every block/selected-bit list and every finite input list, including all short-circuit and rejected optional-result branches.',
    ['MD4TrialStepWork55.candidate_unit_price', 'MD4TrialStepWork55.tail_unit_price',
     'MD4SelectorStepWork55.unit_price', 'MD4CompleteSchedule55.complete_work',
     'MD4CompleteSchedule55.complete_fallback_work', 'MD4CompleteSchedule55.reference_complete_work'],
    cost='42 fixed forward + one inverse + one forward per selected bit; tail at most 73; full program at most (n+1)*70,785,455 unit word steps.',
    boundary='Non-step operations remain separate classes. The conservative complete bound is not advertised as the paper optimized average.')
bundle('P20-23', 'P20', ['Japanese Table 7; English 2.2 prose/Table 3; Japanese p.359 and indexed chapter p.131'],
    'The corrected d4 selector shield, the English b2/b1 conflict and the incorrect third-round constant have explicit Boolean/word counterexamples.',
    'The exact local choice-function inputs and manual MD4 third-round word update; occurrence evidence is labelled separately by version and retrieval mode.',
    ['MD4Collision.f_independent_of_third_iff', 'MD4Collision.naito_table7_printed_zero_fails',
     'MD4PaperCorrections55.c2_selector_independent_iff', 'MD4PaperCorrections55.english_b2_shield_counterexample',
     'MD4PaperVersionErrata55.printed_constant_changes_third_step'],
    boundary='Only observed primary occurrences and algebraically demonstrated errors are confirmed; the four unresolved extraction/layout observations are not promoted to print errata.')

assert len(bundles) == 29
by_id = {row['id']: row for row in bundles}
versions = [
    dict(id='wang-earlier', paperId='P19', pages=18,
         url='https://www.iacr.org/archive/eurocrypt2005/34940001/34940001.pdf',
         rawPdfSha256='351741d8a4f46a4779b7c46b6a10788ffe3cc1d8ecc42f7aa814c86dfa98dbbb',
         reviewMode='Historical primary-PDF visual review and retained Table 6 transcription; not newly downloaded.'),
    dict(id='wang-current-cache', paperId='P19', pages=18,
         url='https://www.iacr.org/archive/eurocrypt2005/34940001/34940001.pdf',
         rawPdfSha256='0503deca6781d3d4d5e8bb4e958737c70b1036b676e9b4a3e5bf4f524a6a59d4',
         reviewMode='Cached primary PDF; pages 9, 15, 16 visually compared, not a claim of a fresh full 18-page inspection.'),
    dict(id='naito-english-summary', paperId='P20', pages=5,
         url='https://eprint.iacr.org/2005/151.pdf', rawPdfSha256=None,
         reviewMode='All five pages of indexed primary PDF text; raw download 403 and visual pages unavailable.'),
    dict(id='naito-japanese-report', paperId='P20', pages=8,
         url='https://ipsj.ixsq.nii.ac.jp/records/44758',
         rawPdfSha256='7f4876cb00892ab9494a622f8cdb71d8b10be89ccc8013f4e8dfa93e065948f4',
         reviewMode='All eight cached primary-PDF pages visually reviewed; printed pages 357-364.'),
    dict(id='naito-published-chapter', paperId='P20', pages=17,
         url='https://doi.org/10.1007/11734727_12', rawPdfSha256=None,
         reviewMode='Complete indexed primary proceedings chapter, printed pages 129-145, sections 2-7 and Tables 1-21. Raw PDF and visual pages unavailable.'),
]
papers = [
    dict(paperId='P19', adoptedScope='MD4 differential, corrected sufficient conditions, single-/multistep modification, worked pairs and stated probability/work models.',
         sections=['2.1', '3', '4', '4.1', '4.2', 'Tables 1-3, 5-6'],
         outsideAdoptedScope=['RIPEMD attack', 'weak-message second-preimage extension', 'a new unconditional population law for MD4 states'],
         bundleIds=[row['id'] for row in bundles if row['paperId'] == 'P19']),
    dict(paperId='P20', adoptedScope='Missing conditions, all interference/carry corrections and appendix modifier families, full nineteen-bit shortcut, examples, conditional probability and work models.',
         sections=['English 2.1-3 and Tables 1-5', 'Japanese 2-6 and Tables 1-8', 'Published 2-7 and Tables 1-21'],
         outsideAdoptedScope=['An unconditional actual-state sampling theorem absent from the paper', 'An actual optimized average obtained by suppressing overhead', 'AST/compiler/runtime verification'],
         bundleIds=[row['id'] for row in bundles if row['paperId'] == 'P20']),
]
table_map = {1: ['P20-05'], 2: ['P20-03', 'P20-05'], 3: ['P20-08'],
             4: ['P20-06'], 5: ['P20-01'], 6: ['P20-01'],
             7: ['P20-16', 'P20-17', 'P20-23'], 8: ['P20-18']}
for number, identifier in enumerate(['P20-02', 'P20-03', 'P20-04', 'P20-05',
        'P20-06', 'P20-07', 'P20-08', 'P20-09', 'P20-10', 'P20-11',
        'P20-12', 'P20-13', 'P20-14'], 9):
    table_map[number] = [identifier]
assert set(table_map) == set(range(1, 22))

errata = []
def disposition(identifier, classification, finding, occurrence, correction, bundle_ids):
    assert all(value in by_id for value in bundle_ids)
    errata.append(dict(id=identifier, classification=classification, finding=finding,
        primaryOccurrence=occurrence, correction=correction, resultBundleIds=bundle_ids))

disposition('P19-E1', 'confirmed-table-error', 'd3/m9 rotation 11 in Wang Table 2.',
    'Both visually reviewed Wang copies; Table 5 gives 7.', 'Use rotation 7.', ['P19-06'])
disposition('P19-A1', 'author-reported-correction', 'Two conditions are missing from the 122-condition path.',
    'Naito English 2.1, Japanese/chapter 4.2 Tables 5-6.',
    'Add a6,30=0 and b4,32=c4,32; the 124-condition implication is proved. No global necessity claim for each condition alone.', ['P19-02', 'P20-01'])
disposition('P19-A2', 'author-reported-correction', 'd5,19 correction can destroy the c5,26 selector equality.',
    'English 2.2, Japanese/chapter 4.1 and Tables 1-2/12.',
    'Use the guarded signed-m1 correction and inverse-m6 fallback. The 7/8 number belongs to a fair-bit model.', ['P20-03', 'P20-05', 'P19-05'])
disposition('P19-A3', 'author-reported-correction', 'The two high-bit corrections interfere with c2,23=0.',
    'Japanese/chapter 4.1 Table 3 and final c6,32 recipe.',
    'Use the full word/carry m14 correction; retain the conditional status of the 3/4 model.', ['P20-08', 'P20-14', 'P19-05'])
disposition('P19-A4', 'author-reported-correction', 'The old c5,29 correction breaks d2,20=a2,20.',
    'English 2.2, Japanese/chapter 4.1 Table 4.',
    'Replace it by the guarded m14 correction with a full word trace.', ['P20-06'])
disposition('P20-E1', 'confirmed-table-error', 'Japanese Table 7 prints zero for the d4 selector shield.',
    'Visually reviewed Japanese Table 7; independent Boolean counterexample.',
    'Use one for every selected d4[i+19] bit, with the stated mask/first-round guards.', ['P20-16', 'P20-23'])
disposition('P20-E2', 'confirmed-prose-conflict', 'English 2.2 prose uses b2 where its Table 3 uses b1.',
    'Indexed five-page primary English text; published discussion uses b1.',
    'Use b1 for the c2 selector equality, as proved by choice-function independence and counterexample.', ['P20-05', 'P20-23'])
disposition('P20-E3', 'confirmed-constant-error', 'Third-round constant is printed as the fourth IV word 0x10325476.',
    'Japanese printed page 359 visually confirmed; published section 2 page 131 independently observed in indexed primary text, without a visual claim.',
    'Use 0x6ed9eba1. The short English summary does not state this constant.', ['P20-23'])
for identifier, finding, occurrence, correction, ids in [
    ('P20-T1', 'Last Table 7 shield loses an index component in extraction.', 'Published Table 7 indexed text.', 'Use the proved mask/choice-function guard; do not confirm a print error without layout evidence.', ['P20-16', 'P20-23']),
    ('P20-T2', 'Table 11 target list extracts 16,17 rather than the path positions 26,27.', 'Published appendix Table 11 indexed text.', 'The source targets 26,27,29,32; keep the extraction question unresolved.', ['P20-04']),
    ('P20-T3', 'Repeated d6,26 extracts in the discussion of d6,29.', 'Published 4.1 indexed text.', 'Use the proved d6,29 target and retain the layout/transcription qualification.', ['P20-12']),
    ('P20-T4', 'Example state extracts reversed per-word hexadecimal nibbles and a heading digit.', 'Published Table 8 indexed text.', 'Use separately verified compression words and full padded digest; no new confirmed print erratum.', ['P20-18']),
]:
    disposition(identifier, 'unresolved-layout-or-transcription', finding, occurrence, correction, ids)
for identifier, finding, ids in [
    ('P20-L1', 'Fair-bit success counts and marginal quarter success do not imply history-wise contraction for related masks.', ['P19-05', 'P20-19']),
    ('P20-L2', 'The nominal expected-work ledger leaves overhead unspecified; a strict three-hash claim needs overhead below 33 in that model.', ['P20-20', 'P20-22']),
]:
    disposition(identifier, 'explicit-model-limitation', finding, 'Probability/work sections of the reviewed primary versions.',
        'Keep the exact law, event, count and cost premises visible; this is not a demonstrated false-paper theorem.', ids)

law_rows = [
    dict(id='historical-fair-bit-model', event='Failure of the ten-independent-fair-bit historical model.',
         premise='The model has 1024 equiprobable outcomes; it is not asserted to describe actual generated MD4 states.',
         success='21/1024', trials=None, exhaustion='One-trial finite enumeration only.',
         bundles=['P19-05'], wholeBound=None),
    dict(id='wang-conditional-repetition', event='All first 4282 complete checks fail.',
         premise='Probability measure; prefix[0]=whole space and mass(prefix[k+1]) <= (1003/1024)*mass(prefix[k]) at every required k.',
         success='At least 21/1024 conditional on each failure prefix, stated as a mass contraction.', trials=4282,
         exhaustion='The all-failed prefix is exactly the event bounded, including no answer at the cap.',
         bundles=['P19-05'], wholeBound='2^-128'),
    dict(id='naito-conditional-repetition', event='All first 309 complete checks fail, or all 2^19 checks fail in the larger stated cap.',
         premise='Probability measure; prefix[0]=whole space and mass(prefix[k+1]) <= (3/4)*mass(prefix[k]) at every required k. Related masks do not prove this.',
         success='At least 1/4 conditional on each failure prefix.', trials=[309, 2**19],
         exhaustion='The initial candidate is included; subsequent candidates are additional trials. Both capped all-failed events are bounded.',
         bundles=['P20-19'], wholeBound='2^-128'),
    dict(id='finite-expected-additional-work', event='Finite additional-trial count and its explicitly priced work.',
         premise='Finite normalized nonnegative weights, 3/4 tail contraction, and separately work <= 87+8*additionalCount+overhead.',
         success=None, trials='Any finite cap', exhaustion='Capped tail-sum identity includes its final cap.',
         bundles=['P20-20'], wholeBound=None,
         conclusion='E[additionalCount] <= 3; E[work] <= 111+overhead; strict <144 only with overhead<33.'),
    dict(id='complete-actual-source', event='Wrong or no distinct ordinary padded-digest collision returned by the complete mathematical source.',
         premise='Every finite starting-block list; deterministic computed zero-input completion. Any probability law on the input lists.',
         success='Event complement is the whole space.', trials='Every finite outer list plus completion',
         exhaustion='All rejected candidates/outer attempts and computed fallback are included; no calibration route is claimed.',
         bundles=['P20-21', 'P20-22'], wholeBound='0 <= 2^-128',
         costBound='(length(inputs)+1)*70,785,455 unit forward/inverse word steps; non-step operations are separate.'),
]
review = dict(schemaVersion=1, status='reviewed-pending-mechanical-acceptance', pureMathematicsOnly=True,
    paperIds=['P19', 'P20'], resultBundleCount=len(bundles), resultBundles=bundles,
    papers=papers, primaryVersions=versions,
    publishedChapterTableMap=[dict(table=number, resultBundleIds=ids) for number, ids in table_map.items()],
    errataDispositions=errata, probabilityAndWorkLaws=law_rows,
    componentReceipts={path: digest(path) for path in components},
    checkedReceiptUnionNames=2817, freshJoined2817Query=False, freshCombinedSourceBuild=False,
    currentPrimaryMatrix='docs/MD4_PRIMARY_VERSION_REVIEW.md',
    primaryReviewEvidence=['outputs/research/mathematics/md4-primary-review-evidence.json',
        'outputs/research/mathematics/md4-cached-primary-review-evidence.json',
        'outputs/research/mathematics/md4-version-comparison-wip.json'],
    mathematicalScopeReviewCompleted=True, nativeCodeChanged=False, nativeCodeExecuted=False,
    sourceCorrespondenceRule='Actual input reachability uses sourceProgram initial = some prepared and the complete host result equality. Unlinked existential stage witnesses are not accepted as input/output refinement.',
    fullPaperImplementedOrProved=False, actualMD4SamplingLawProved=False,
    actualPaperOptimizedAverageProved=False, completeW4=False, completeW5=False,
    completeR104b4=False, completeGoal=False)
(ROOT / TARGET).write_text(json.dumps(review, ensure_ascii=False, indent=2) + '\n', encoding='utf8')
print(json.dumps(dict(prepared=True, bundles=len(bundles), mappedNames=len({name for bundle in bundles for name in bundle['theoremNames']}), completeR104b4=False)))

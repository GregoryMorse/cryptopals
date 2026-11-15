"""Register the reviewed four-paper RC4 subset with exact source declarations."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
BASE = 'outputs/research/mathematics/'
TARGET = BASE + 'paper-scope-p21-p24-review.json'
sys.path.insert(0, str(ROOT / 'scripts'))
from check_proof_coverage import NAMESPACE, THEOREM, without_comments


def read(path):
    return json.loads((ROOT / path).read_text(encoding='utf8'))


plan = read(BASE + 'rc4-paper-scope-audit-plan.json')
declarations = {}
boundary = re.compile(r'^(?:(?:private|protected|public)\s+)?(?:theorem|lemma|def|abbrev|opaque|structure|instance|inductive)\b|^end\b|^set_option\b|^attribute\b', re.M)
for path, expected in plan['sourceSha256'].items():
    assert sha256((ROOT / path).read_bytes()).hexdigest() == expected
    if Path(path).stem.startswith('Audit'):
        continue
    raw = (ROOT / path).read_text(encoding='utf8')
    masked = without_comments(raw)
    namespace, = NAMESPACE.findall(masked)
    for match in THEOREM.finditer(masked):
        name = namespace + '.' + match.group(1)
        if name not in plan['theoremNames']:
            continue
        following = boundary.search(masked, match.end())
        block = raw[match.start():following.start() if following else len(raw)].rstrip()
        assert name not in declarations
        declarations[name] = dict(name=name, source=path, sourceSha256=expected,
            line=raw.count('\n', 0, match.start())+1, exactDeclarationBlock=block,
            declarationBlockSha256=sha256(block.encode()).hexdigest())
assert set(declarations) == set(plan['theoremNames']), sorted(set(plan['theoremNames'])-set(declarations))
bundles = []


def bundle(identifier, paper, location, claim, domain, names, law='Deterministic finite mathematics; no population inference.', boundary='The exact theorem retains every displayed premise.'):
    names = ['Cryptopals.'+name for name in names]
    assert names and all(name in declarations for name in names)
    bundles.append(dict(id=identifier, paperId=paper, primaryLocation=location,
        claim=claim, domain=domain, law=law, boundary=boundary, theoremNames=names,
        exactDeclarations=[declarations[name] for name in names]))


bundle('P21-01','P21','4.1 / Algorithm 4',
    'All-bin XOR-shift likelihood scoring, displaced-candidate identities, maximal winner and correctness under strict separation.',
    'All finite byte histograms and real weight functions; strict separation is explicit when used.',
    ['RC4Likelihood.correct_candidate_score','RC4Likelihood.displaced_candidate_score','RC4Likelihood.winner_max','RC4Likelihood.winner_correct_of_strict_separation'])
bundle('P21-02','P21','4.1 likelihood product versus log score',
    'The exact integer-product estimator and the all-bin logarithmic score agree through the stated log-product identity.',
    'Finite byte histograms and the theorem\'s positive count/log domains; no floating-point equality is assumed.',
    ['RC4LikelihoodExact.log_score_eq_sum','RC4LikelihoodExact.winner_max','RC4LikelihoodExact.winner_correct_of_strict_separation'])
bundle('P21-03','P21','Algorithm 4 implemented with certified integer weights',
    'Manual exponentiation, polynomial numerator, rounded weight and score folds equal their mathematical definitions.',
    'Every integer base/nonnegative exponent and every finite count histogram in the declared signed-integer model.',
    ['RC4ReferencePowerLoop.power_manual_correct','RC4ReferencePowerLoop.eight_term_numerator_eq_model',
     'RC4ReferencePowerLoop.loop_weight_eq_certified_model','RC4ReferencePowerLoop.score_loop_eq_host'])
bundle('P21-04','P21','Finite winner and observed release margin',
    'The first-max scan, runner-up including negative scores, strict margin and certificate agree with the modeled selector.',
    'All 256 candidates and exact integer scores, with the reference and sample counts in the literal theorem.',
    ['RC4HostMargin56.manual_winner_eq_model','RC4HostMargin56.runner_up_lt_iff',
     'RC4HostMargin56.manual_margin_eq_model','RC4HostMargin56.margin_guard_iff_certificate'])
bundle('P21-05','P21','Fresh-key observations and aligned histograms',
    'Known-prefix byte extraction and incremental/resumed histogram loops have the exact keystream/ciphertext model.',
    'Uniform sixteen-byte key definitions, positions 16/32 and the sixteen-alignment thirty-byte layout.',
    ['RC4MomentCalibrationHost.z16_known_prefix','RC4MomentCalibrationHost.z32_known_prefix',
     'RC4ReferenceHistogramLoop.tally_resume','RC4ReferenceHistogramLoop.tally_ciphertext_eq_alignment'])
bundle('P21-06','P21','Finite-sample mathematics extending the paper experiment',
    'Rational upper weights dominate the affinity term; centered moments and exponential Markov yield exact sample tails.',
    'The finite nonnegative law, bounded-weight, normalization and moment premises in each theorem.',
    ['RC4ScoreMoment.sqrt_le_root_upper','RC4ScoreMoment.rounded_weight_dominates',
     'RC4ScoreMoment.centered_exponential_moment','RC4ScoreMoment.finite_exponential_markov'])
bundle('P21-07','P21','Selective qualification route, not the full release gate',
    'False qualification and accepted-but-wrong/no-certificate have their exact selective bounds.',
    'The fixed score weights and fresh uniform-key sampling/product domains in the declarations.',
    ['RC4ScoreMomentJoint.uniform_key_score_moment_false_qualification_130',
     'RC4ScoreMomentAttack.accepted_actual_joint_wrong_or_no_certificate_128'],
    law='Fresh IID samples and declared weight/moment hypotheses, as applicable.',
    boundary='This accepted-only event does not include calibration rejection; it is not substituted for the total theorem.')
bundle('P21-08','P21','Exact operational population premise and guards',
    'Integer observed guards equal the real moment guards, and H_RC4 implies every score-moment gap required for recovery.',
    'The actual uniform-key output population and fixed table-derived weights; H_RC4 is an explicit premise.',
    ['RC4ScoreMomentTotal.all_integer_guards_iff','RC4ScoreMomentTotal.interior_implies_actual_moments'],
    law='H_RC4 = Interior at uniformKeyPopulation and normalizedWeights; no empirical pass proves that proposition.')
bundle('P21-09','P21','Operational calibration rejection',
    'Rejection of any of the two-position/255-shift first/second-moment guards is bounded by 2^-130.',
    'At least 100*2^29 IID uniform keys; the two bytes within a key can be dependent.',
    ['RC4ScoreMomentTotal.all_rejection_130','RC4ScoreMomentTotal.uniform_key_rejection_130'],
    law='H_RC4, measurable independent uniform keys and the full finite calibration budget.')
bundle('P21-10','P21','Whole-cookie wrong or missing-margin tail',
    'The union over thirty bytes and 255 rivals bounds wrong winners or absent required margins by 2^-129.',
    'Sixteen alignments of 1,016,985,400 queries and the exact weight-error/moment domains.',
    ['RC4ScoreMomentAttack.direct_moment_attack_budget_129','RC4ScoreMomentAttack.direct_integer_wrong_or_no_certificate_129'],
    law='The stated per-position sequence law and score-moment bound; no independence between rivals or byte positions is required.')
bundle('P21-11','P21','Complete operational result and union',
    'Actual modeled finish != some cookie is calibration rejection or recovery failure, with total mass <=3*2^-130<=2^-128.',
    'Every thirty-byte cookie and the finite measurable product sampling model in the parent theorem.',
    ['RC4HostResult56.recover_failure_iff','RC4HostResult56.finish_failure_iff',
     'RC4HostResult56.conditional_finish_failure_130_tripled','RC4HostResult56.conditional_finish_failure_128'],
    law='H_RC4 and independent uniform samples within each alignment; calibration and attack have the stated product law.',
    boundary='Wrong, no release, rejected calibration and missing margin are included. OS/runtime failure is outside the mathematical sampling model.')
bundle('P21-12','P21','Independent empirical support, separate from total recovery',
    'A predeclared IID 2^39-key test bounds false certification by 2^-130; its pass-and-later-fail joint event is <=2^-128.',
    'Fresh test keys independent of the fixed table and subsequent recovery experiment, with their exact finite budgets.',
    ['RC4EmpiricalInterior.uniform_key_integer_guard_false_interior_130',
     'RC4EmpiricalGate.uniform_key_empirical_pass_and_failure_128'],
    law='Exact fresh-key and product-law premises; no actual-output-law premise in the joint-event theorem.',
    boundary='Validation rejection and posterior truth of H_RC4 are not bounded by that joint event.')
bundle('P21-13','P21','Published table arithmetic and moment transport',
    'Kernel-checked squared XOR distances certify the reference rows\' moment margins and finite empirical interior.',
    'The pinned 2^45 observed rows; numerical table laws, not the exact 2^128-key population.',
    ['RC4L2Concrete.empirical_reference_interior','RC4L2Concrete.z16_reference_first_l2_transfer',
     'RC4L2Concrete.z32_reference_second_l2_transfer','RC4EmpiricalInterior.paper_table_has_margin'],
    boundary='A source/data hash or table moment proof does not prove IID provenance or actual population accuracy.')
bundle('P21-14','P21','Optional exact-keyspace sufficient conditions',
    'Exact first/second keyspace sums or two squared-distance inequalities imply the full conditional total bound.',
    'All 2^128 keys with the actual repeated-key KSA/PRGA definitions and fixed reference table.',
    ['RC4ScoreMomentKeyspace.keyspace_bounds_imply_total_128','RC4L2Transfer.keyspace_distance_implies_total_128'],
    law='The exact keyspace inequalities are hypotheses; neither is inferred from observed histograms.',
    boundary='These are sufficient-condition implications, not a completed population census or a new scheduled research task.')
bundle('P21-15','P21','Complete operational query accounting',
    'Calibration plus all sixteen alignments uses 69,958,857,600 physical queries and fits signed 64-bit counting.',
    'The minimum operational budgets, distinct from the separate 2^39 validation run.',
    ['RC4HostResult56.minimum_query_budget','RC4HostResult56.minimum_query_counter_safe'])
bundle('P22-01','P22','Theorem 9 and its final proof simplification, P22-E1',
    'Finite-event partition proves the component mixture; its correct simplification includes N*c, and an exact literal illustration refutes the printed simplification.',
    'Arbitrary finite rational event masses, nonzero rational N and rational conditional component c.',
    ['RC4PaperMixture.partition_event','RC4PaperMixture.mixture_of_component_masses',
     'RC4PaperMixture.corrected_keylength_mixture','RC4PaperMixture.printed_expression_difference',
     'RC4PaperMixture.seven_over_N_illustration','RC4PaperMixture.printed_formula_conflicts_with_mixture'],
    law='The paper\'s complementary-event uniformity and its conditional path values remain premises.',
    boundary='The visually confirmed algebra erratum does not refute the empirical bias or prove its exact size.')
bundle('P22-02','P22','Internal-state randomness scope',
    'The seventeenth KSA key byte repeats the first, which the first KSA swap index already determines; unequal repeated pairs have conditional probability zero.',
    'Every sixteen-byte key and the exact KSA round-key/index definitions.',
    ['RC4KSARepeatedKey.seventeenth_round_reuses_first',
     'RC4KSARepeatedKey.seventeenth_key_determined_by_first_ksa_index',
     'RC4KSARepeatedKey.conditional_repeat_probability_one','RC4KSARepeatedKey.conditional_unequal_probability_zero'],
    boundary='This is a model-scope obstruction to fresh-byte arguments, not a proof of a specific output-byte inequality.')
bundle('P23-01','P23','Preprint 4/Theorems 10-11; journal Theorems 11-12',
    'The event split is exact under stated component masses; published complementary-path approximations are retained as model premises rather than exact population theorems.',
    'Key-length multiples including 16 and 32; finite event partition with explicitly supplied component probabilities.',
    ['RC4PaperMixture.partition_event','RC4PaperMixture.mixture_of_component_masses'],
    law='Random association, uniform complementary paths and earlier approximate state formulas are not supplied with a quantified error term.',
    boundary='No unrelated anomaly algorithm is required; the operational H_RC4 is a separate project hypothesis, not a verbatim paper theorem.')
bundle('P23-02','P23','Uniform-permutation-state transfer scope',
    'The actual key-state support has uniform-key probability one but uniform-permutation probability <=2^-1500, including after fixed PRGA steps.',
    'All sixteen-byte keys, byte permutations and every fixed number of subsequent PRGA steps.',
    ['RC4KeyScheduleSupport.uniform_key_reachable_probability_one','RC4KeyScheduleSupport.reachable_support_tiny',
     'RC4KeyScheduleSupport.uniform_permutation_event_gap_after'],
    boundary='A whole-state event gap does not establish a large gap for any particular output-byte marginal.')
bundle('P24-01','P24','Lemma 1, Equation 8, Corollary 1 and model qualification',
    'The exact event-partition mathematics is separated from ideal-randomness substitution; the all-bin estimator retains every shift\'s explicit moment premise.',
    'Positions 16/32 in the paper\'s initial-byte range, plus arbitrary finite histograms/weights for the identifiability boundary.',
    ['RC4PaperMixture.partition_event','RC4Likelihood.indistinguishable_of_shift_invariant',
     'RC4ScoreMomentTotal.interior_implies_actual_moments'],
    law='The stated zero-bin approximation is supporting evidence. No quantified all-bin/shift error is supplied by that single-bin result.',
    boundary='Do not promote Corollary 1 to a rigorous actual-key all-shift recovery hypothesis or implement unrelated broadcast variants silently.')

review = dict(schemaVersion=1, paperIds=['P21','P22','P23','P24'], resultBundles=bundles,
    resultBundleCount=len(bundles), mathematicalScopeReviewCompleted=True, pureMathematicsOnly=True,
    populationHypothesis='Cryptopals.RC4ScoreMomentTotal.H_RC4', populationHypothesisProved=False,
    fullPapersImplementedOrProved=False, unconditionalTotalRecoveryProved=False,
    confirmedErrata=['P22-E1'], primaryMixtureEvidence=BASE+'rc4-primary-mixture-review.json',
    primaryVersions=[
        dict(paperId='P21',url='https://www.isg.rhul.ac.uk/tls/RC4biases.pdf',version='Full version 2013-07-08',review='Indexed primary PDF text, sections 3.1/4.1/5.1; 31 pages.'),
        dict(paperId='P22',url='https://souravsengupta.com/publications/2011_sac.pdf',version='Author SAC 2011 PDF',review='Indexed primary text plus downloaded 18-page PDF and visual check of PDF page 16.'),
        dict(paperId='P23',url='https://eprint.iacr.org/2013/502.pdf',version='ePrint 2013/502',review='Indexed primary PDF text, section 4 and appendix proofs; direct raw fetch returned 403.'),
        dict(paperId='P23',url='https://souravsengupta.com/publications/2015_dcc.pdf',version='DCC 77 (2015), 231-253',review='Indexed primary chapter text, Theorems 11/12; no visual-page claim.'),
        dict(paperId='P24',url='https://souravsengupta.com/publications/2011_fse.pdf',version='Author FSE 2011 PDF',review='Indexed primary PDF text, Lemma 1/Equation 8/Corollary 1 and explicit approximation discussion; 19 pages.')],
    totalFailure=dict(event='finish != some cookie',calibrationRejection='2^-130',attackWrongOrMissingMargin='2^-129',
        union='3*2^-130 < 2^-128',calibrationSamples=100*2**29,samplesPerAlignment=1016985400,alignments=16,
        independentByteOrRivalScoresRequired=False,validationRejectionBound=None),
    completeR104b5=False, completeGoal=False)
(ROOT / TARGET).write_text(json.dumps(review, ensure_ascii=False, indent=2)+'\n',encoding='utf8')
print(json.dumps(dict(prepared=True,bundles=len(bundles),mappedNames=len({n for b in bundles for n in b['theoremNames']}))))

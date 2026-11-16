import P256SignedRecoveryWord
import P256ObservationCertificate
import P256CurveCardinality
import P256SignedPublicCheck
import P256ScalarCoefficientLoop

set_option autoImplicit false

/-! Full-public-value readout makes every returned canonical scalar exact,
even with adversarial observations. Completion uses the explicitly stated
good-data event; its probability belongs to the following work package.
The raw full/x observation binding is inherited from the actual scalar API. -/
namespace Cryptopals.P256SignedRecoveryGroup

open P256SignedSequence P256SignedCandidateScan P256SignedRecovery P256SignedRecoveryWord

def publicTest {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order : Nat) (publicValue : G) (candidate : Nat) : Bool :=
  decide (candidate < order ∧ candidate • base = publicValue)

theorem public_test_exact {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order : Nat) (publicValue : G) (candidate : Nat) :
    publicTest base order publicValue candidate = true ↔ candidate < order ∧ candidate • base = publicValue := by
  simp only [publicTest, decide_eq_true_eq]

theorem public_test_accepts_true {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order secret : Nat) (publicValue : G)
    (canonical : secret < order) (given : publicValue = secret • base) :
    publicTest base order publicValue secret = true :=
  (public_test_exact base order publicValue secret).2 ⟨canonical, given.symm⟩

theorem public_test_unique {G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order secret : Nat) (publicValue : G)
    (exactOrder : addOrderOf base = order) (canonical : secret < order)
    (given : publicValue = secret • base) (candidate : Nat)
    (accepted : publicTest base order publicValue candidate = true) : candidate = secret := by
  obtain ⟨within, equal⟩ := (public_test_exact base order publicValue candidate).1 accepted
  apply nsmul_injOn_Iio_addOrderOf (x := base)
    (by simpa only [exactOrder, Set.mem_Iio] using within)
    (by simpa only [exactOrder, Set.mem_Iio] using canonical)
  exact equal.trans given

theorem returned_scalar_is_exact {S G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order budget secret : Nat) (publicValue : G)
    (exactOrder : addOrderOf base = order) (canonical : secret < order)
    (given : publicValue = secret • base)
    (source : S → List Int → Observation × S) (state : S) (candidate : Nat)
    (returned : (recover order budget source (publicTest base order publicValue) state).key = some candidate) :
    candidate = secret :=
  public_test_unique base order secret publicValue exactOrder canonical given candidate
    (recover_sound order budget source (publicTest base order publicValue) state candidate returned)

theorem no_answer_or_exact {S G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order budget secret : Nat) (publicValue : G)
    (exactOrder : addOrderOf base = order) (canonical : secret < order)
    (given : publicValue = secret • base)
    (source : S → List Int → Observation × S) (state : S) :
    (recover order budget source (publicTest base order publicValue) state).key = none ∨
      (recover order budget source (publicTest base order publicValue) state).key = some secret := by
  cases result : (recover order budget source (publicTest base order publicValue) state).key with
  | none => exact Or.inl rfl
  | some candidate =>
      have same := returned_scalar_is_exact base order budget secret publicValue exactOrder canonical given source state candidate result
      simp only [same, or_true]

theorem complete_under_good_data {S G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order budget secret : Nat) (publicValue : G)
    (exactOrder : addOrderOf base = order) (canonical : secret < order)
    (width : secret < 2 ^ 256) (given : publicValue = secret • base)
    (source : S → List Int → Observation × S) (state : S)
    (good : GoodAlong order budget source state [] 0 (visible secret)) :
    (recover order budget source (publicTest base order publicValue) state).key = some secret :=
  recover_complete order budget source (publicTest base order publicValue) state secret canonical width
    (public_test_accepts_true base order secret publicValue canonical given)
    (public_test_unique base order secret publicValue exactOrder canonical given) good

theorem whole_failure_requires_bad_data {S G : Type*} [AddCommGroup G] [DecidableEq G]
    (base : G) (order budget secret : Nat) (publicValue : G)
    (exactOrder : addOrderOf base = order) (canonical : secret < order)
    (width : secret < 2 ^ 256) (given : publicValue = secret • base)
    (source : S → List Int → Observation × S) (state : S)
    (failure : (recover order budget source (publicTest base order publicValue) state).key ≠ some secret) :
    ¬ GoodAlong order budget source state [] 0 (visible secret) := by
  intro good
  exact failure (complete_under_good_data base order budget secret publicValue exactOrder canonical width given source state good)

theorem standard_curve_no_wrong {S : Type*} (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : S → List Int → Observation × S) (state : S) (candidate : Nat)
    (returned : (recover P256CurveParameters.order budget source
      (publicTest P256CurveParameters.generator P256CurveParameters.order publicValue) state).key = some candidate) :
    candidate = secret :=
  returned_scalar_is_exact P256CurveParameters.generator _ budget secret publicValue
    P256CurveCardinality.generator_exact_order canonical given source state candidate returned

theorem standard_curve_complete {S : Type*} (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : S → List Int → Observation × S) (state : S)
    (good : GoodAlong P256CurveParameters.order budget source state [] 0 (visible secret)) :
    (recover P256CurveParameters.order budget source
      (publicTest P256CurveParameters.generator P256CurveParameters.order publicValue) state).key = some secret := by
  have width : secret < 2 ^ 256 :=
    canonical.trans_le P256CurveParameters.order_width.2
  exact complete_under_good_data P256CurveParameters.generator _ budget secret publicValue
    P256CurveCardinality.generator_exact_order canonical width given source state good

def standardRecover {S : Type*} (budget : Nat)
    (source : S → List Int → Observation × S)
    (publicValue : P256CurveParameters.curve.Point) (state : S) : Report :=
  recover P256CurveParameters.order budget source
    (P256SignedPublicCheck.manualTest
      (AffineCanonicalCoordinates.pointCoordinates P256CarryFault.prime publicValue)) state

theorem standard_manual_no_wrong {S : Type*} (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : S → List Int → Observation × S) (state : S) (candidate : Nat)
    (returned : (standardRecover budget source publicValue state).key = some candidate) : candidate = secret := by
  have accepted := recover_sound P256CurveParameters.order budget source
    (P256SignedPublicCheck.manualTest (AffineCanonicalCoordinates.pointCoordinates P256CarryFault.prime publicValue))
    state candidate returned
  apply public_test_unique P256CurveParameters.generator P256CurveParameters.order secret publicValue
    P256CurveCardinality.generator_exact_order canonical given candidate
  exact (public_test_exact _ _ _ _).2 ((P256SignedPublicCheck.manual_test_exact publicValue candidate).1 accepted)

theorem standard_manual_complete {S : Type*} (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : S → List Int → Observation × S) (state : S)
    (good : GoodAlong P256CurveParameters.order budget source state [] 0 (visible secret)) :
    (standardRecover budget source publicValue state).key = some secret := by
  apply recover_complete P256CurveParameters.order budget source _ state secret canonical
    (canonical.trans_le P256CurveParameters.order_width.2)
  · exact (P256SignedPublicCheck.manual_test_exact publicValue secret).2 ⟨canonical, given.symm⟩
  · intro candidate accepted
    apply public_test_unique P256CurveParameters.generator _ secret publicValue
      P256CurveCardinality.generator_exact_order canonical given candidate
    exact (public_test_exact _ _ _ _).2 ((P256SignedPublicCheck.manual_test_exact publicValue candidate).1 accepted)
  · exact good

theorem standard_manual_failure_requires_bad_data {S : Type*} (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : S → List Int → Observation × S) (state : S)
    (failure : (standardRecover budget source publicValue state).key ≠ some secret) :
    ¬ GoodAlong P256CurveParameters.order budget source state [] 0 (visible secret) := by
  intro good
  exact failure (standard_manual_complete budget secret publicValue canonical given source state good)

theorem standard_manual_failure_iff_none {S : Type*} (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : S → List Int → Observation × S) (state : S) :
    (standardRecover budget source publicValue state).key ≠ some secret ↔
      (standardRecover budget source publicValue state).key = none := by
  constructor
  · intro failure
    cases found : (standardRecover budget source publicValue state).key with
    | none => rfl
    | some candidate =>
        have same := standard_manual_no_wrong budget secret publicValue canonical given source state candidate found
        exact False.elim (failure (by simpa only [same] using found))
  · intro absent
    rw [absent]
    intro impossible
    cases impossible

theorem standard_manual_work_bound {S : Type*} (budget : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (source : S → List Int → Observation × S) (state : S) :
    let report := standardRecover budget source publicValue state
    report.stages ≤ 52 ∧ report.attempts ≤ 52 * budget ∧
      report.oracleQueries ≤ report.attempts ∧ report.publicTests ≤ 1717 :=
  recover_work_bound _ budget source _ state

theorem manual_source_nonfinal_digit (scalar index : Nat) (width : scalar < 2 ^ 256) (small : index ≤ 50) :
    P256WindowBooth.signed (P256WindowBooth.booth
      (P256WindowWords.window (P256CarryLimb.unpack scalar) (5 * index + 4))) =
        P256ScalarHorner.digit (2 * scalar) (index + 1) := by
  rw [P256WindowBooth.signed_exact _ (P256ScalarFlags.source_window_bound _ _),
    P256ScalarCoefficientLoop.source_digit _ (P256CarryLimb.unpack_bounded _) index small,
    P256CarryLimb.pack_unpack scalar (P256CarryLimb.radix_four.symm ▸ width)]

theorem manual_source_final_digit (scalar : Nat) (width : scalar < 2 ^ 256) :
    P256WindowBooth.signed (P256WindowBooth.booth
      (P256WindowArithmetic.mask6 (P256WindowArithmetic.left (P256CarryLimb.unpack scalar).w0 1))) =
        P256ScalarHorner.digit (2 * scalar) 0 := by
  rw [P256WindowBooth.final_signed _ (P256CarryLimb.unpack_bounded _),
    P256CarryLimb.pack_unpack scalar (P256CarryLimb.radix_four.symm ▸ width), P256ScalarHorner.digit_zero]

inductive Projection where
  | full
  | xOnly

open P256ObservationCertificate

variable {F : Type*} [Field F] [DecidableEq F]

def simulated (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base) (scalar : Nat) : Bool :=
  match profile with
  | .full => fullOutcome b probe.input ((probe.multiplier : Int) • base) scalar
  | .xOnly => xOutcome b probe.input ((probe.multiplier : Int) • base) scalar

def response (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat) : Bool :=
  match profile with
  | .full => sharedFullResponse b base probe publicValue scalar
  | .xOnly => sharedXResponse b base probe publicValue scalar

def sampled (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (prediction : Int → Bool) : Observation :=
  ⟨prediction, response profile b base probe publicValue scalar, true⟩

def RegionFaithful (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (order : Nat) (known : List Int) (prediction : Int → Bool) : Prop :=
  ∀ scalar < order, ∀ digit rest,
    visible scalar = known ++ digit :: rest → prediction digit = simulated profile b base probe scalar

theorem response_eq_simulated (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (given : publicValue = (scalar : Int) • base) :
    response profile b base probe publicValue scalar = simulated profile b base probe scalar := by
  cases profile
  · exact shared_full_response_eq_simulation b base probe scalar publicValue given
  · exact shared_x_response_eq_simulation b base probe scalar publicValue given

theorem faithful_sample_retains_true_digit (profile : Projection) (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (probe : Probe b base)
    (publicValue : (AffinePointArithmetic.curve (-3) b).Point) (scalar order : Nat)
    (known : List Int) (prediction : Int → Bool) (digit : Int) (rest : List Int)
    (canonical : scalar < order) (given : publicValue = (scalar : Int) • base)
    (word : visible scalar = known ++ digit :: rest)
    (faithful : RegionFaithful profile b base probe order known prediction) :
    (sampled profile b base probe publicValue scalar prediction).Agrees digit := by
  intro _
  change prediction digit = response profile b base probe publicValue scalar
  rw [response_eq_simulated profile b base probe publicValue scalar given]
  exact faithful scalar canonical digit rest word

theorem unavailable_attempt_retains_every_digit (digit : Int) : skipped.Agrees digit := by
  simp [Observation.Agrees, skipped]

end Cryptopals.P256SignedRecoveryGroup

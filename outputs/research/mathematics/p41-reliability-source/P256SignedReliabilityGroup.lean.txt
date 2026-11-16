import P256SignedAdaptiveRecovery
import P256SignedReliabilityBudget
import P256SignedRecoveryGroup

set_option autoImplicit false

/-! The complete probability event is the output of the independently
verified manual controller. Wrong returns have empty event; no answer is
charged to actual adaptive scan failures. The quantitative laws are theorem
premises and are not attributed to the population or the source paper. -/
namespace Cryptopals.P256SignedReliabilityGroup

open MeasureTheory P256SignedCandidateScan P256SignedSequence
open P256SignedRecoveryGroup P256SignedRecoveryWord
open P256SignedAdaptiveRecovery P256SignedReliabilityBudget

variable {Ω S : Type*} [MeasurableSpace Ω]
variable (P : Measure Ω) [IsProbabilityMeasure P]

omit [IsProbabilityMeasure P] in
theorem wrong_return_probability (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S) :
    P.real {ω | ∃ candidate, (standardRecover budget (source ω) publicValue (state ω)).key = some candidate ∧
      candidate ≠ secret} = 0 := by
  have empty : {ω | ∃ candidate, (standardRecover budget (source ω) publicValue (state ω)).key = some candidate ∧
      candidate ≠ secret} = ∅ := by
    ext ω
    constructor
    · rintro ⟨candidate, returned, different⟩
      exact False.elim (different (standard_manual_no_wrong budget secret publicValue canonical given (source ω) (state ω) candidate returned))
    · intro absent
      exact False.elim absent
  rw [empty, measureReal_empty]

omit [MeasurableSpace Ω] [IsProbabilityMeasure P] in
theorem failure_event_is_no_answer (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S) :
    {ω | (standardRecover budget (source ω) publicValue (state ω)).key ≠ some secret} =
      {ω | (standardRecover budget (source ω) publicValue (state ω)).key = none} := by
  ext ω
  exact standard_manual_failure_iff_none budget secret publicValue canonical given (source ω) (state ω)

theorem whole_failure_probability (budget secret : Nat)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (error contraction : ℝ) (errorNonnegative : 0 ≤ error) (ratioNonnegative : 0 ≤ contraction)
    (law : AlongLaw P P256CurveParameters.order budget source error contraction
      state Set.univ [] 0 (visible secret)) :
    P.real {ω | (standardRecover budget (source ω) publicValue (state ω)).key ≠ some secret} ≤
      (52 : ℝ) * ((budget : ℝ) * error + 33 * contraction ^ budget) := by
  have included := canonical_word_included P256CurveParameters.order secret canonical
    (canonical.trans_le P256CurveParameters.order_width.2)
  have bound := good_data_from_adaptive_laws P P256CurveParameters.order budget source state
    Set.univ [] 0 (visible secret) included error contraction errorNonnegative ratioNonnegative law
  have covered : {ω | (standardRecover budget (source ω) publicValue (state ω)).key ≠ some secret} ⊆
      {ω | ω ∈ Set.univ ∧ ¬ GoodAlong P256CurveParameters.order budget (source ω) (state ω) [] 0 (visible secret)} := by
    intro ω failure
    exact ⟨Set.mem_univ ω, standard_manual_failure_requires_bad_data budget secret publicValue canonical given (source ω) (state ω) failure⟩
  have lengthBound : ((visible secret).length : ℝ) ≤ 52 := by exact_mod_cast visible_length secret
  exact (measureReal_mono covered).trans (bound.trans
    (mul_le_mul_of_nonneg_right lengthBound (by positivity)))

theorem whole_engineering_bound (block secret : Nat) (positive : 0 < block) (bounded : block ≤ 2 ^ 32)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (error : ℝ) (errorNonnegative : 0 ≤ error) (errorBound : error ≤ (1 : ℝ) / 2 ^ 175)
    (law : AlongLaw P P256CurveParameters.order (attempts block) source error (ratio block)
      state Set.univ [] 0 (visible secret)) :
    P.real {ω | (standardRecover (attempts block) (source ω) publicValue (state ω)).key ≠ some secret} ≤
      (1 : ℝ) / 2 ^ 128 :=
  (whole_failure_probability P (attempts block) secret publicValue canonical given source state error (ratio block)
    errorNonnegative (ratio_nonnegative block positive) law).trans
      (whole_allocation block positive bounded error errorBound)

theorem no_answer_engineering_bound (block secret : Nat) (positive : 0 < block) (bounded : block ≤ 2 ^ 32)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (error : ℝ) (errorNonnegative : 0 ≤ error) (errorBound : error ≤ (1 : ℝ) / 2 ^ 175)
    (law : AlongLaw P P256CurveParameters.order (attempts block) source error (ratio block)
      state Set.univ [] 0 (visible secret)) :
    P.real {ω | (standardRecover (attempts block) (source ω) publicValue (state ω)).key = none} ≤
      (1 : ℝ) / 2 ^ 128 := by
  rw [← failure_event_is_no_answer (attempts block) secret publicValue canonical given source state]
  exact whole_engineering_bound P block secret positive bounded publicValue canonical given source state
    error errorNonnegative errorBound law

theorem exact_retention_engineering_bound (block secret : Nat) (positive : 0 < block)
    (publicValue : P256CurveParameters.curve.Point)
    (canonical : secret < P256CurveParameters.order)
    (given : publicValue = secret • P256CurveParameters.generator)
    (source : Ω → S → List Int → Observation × S) (state : Ω → S)
    (law : AlongLaw P P256CurveParameters.order (block * 139) source 0 (ratio block)
      state Set.univ [] 0 (visible secret)) :
    P.real {ω | (standardRecover (block * 139) (source ω) publicValue (state ω)).key ≠ some secret} ≤
      (1 : ℝ) / 2 ^ 128 := by
  have bound := whole_failure_probability P (block * 139) secret publicValue canonical given source state
    0 (ratio block) le_rfl (ratio_nonnegative block positive) law
  simp only [mul_zero, zero_add] at bound
  exact bound.trans (by simpa only [mul_assoc] using no_error_allocation block positive)

end Cryptopals.P256SignedReliabilityGroup

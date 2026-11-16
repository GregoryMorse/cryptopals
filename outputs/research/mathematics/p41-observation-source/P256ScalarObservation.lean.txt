import P256ObservationCoordinates
import P256ScalarGroupComplete

set_option autoImplicit false

/-! Mathematical observations of the actual bounded raw scalar API. The
outer Option records rejection; the inner Option is projective infinity.
Neither is conflated with an invalid finite coordinate pair. -/
namespace Cryptopals.P256ScalarObservation

open P256PointAlgebra (Point)
open P256CarryFault P256CarryLimb P256ScalarGroupPrimitives
open P256ObservationCoordinates

variable {F : Type*} [Field F] [DecidableEq F]

def normalizedRun (input : Point Nat) (scalar : Nat) : Option (AffinePointArithmetic.Raw F) :=
  (P256ScalarComplete.run input scalar).map P256ObservationCoordinates.normalize

def fullAgreement (result : Option (AffinePointArithmetic.Raw F))
    (expected : AffinePointArithmetic.Raw F) : Bool :=
  decide (result = some expected)

def xAgreement (result : Option (AffinePointArithmetic.Raw F))
    (expected : AffinePointArithmetic.Raw F) : Bool :=
  decide (result.map xCoordinate = some (xCoordinate expected))

omit [Field F] in
theorem full_agreement_iff (result : Option (AffinePointArithmetic.Raw F))
    (expected : AffinePointArithmetic.Raw F) :
    fullAgreement result expected = true ↔ result = some expected := by
  simp only [fullAgreement, decide_eq_true_eq]

omit [Field F] in
theorem full_implies_x_agreement (result : Option (AffinePointArithmetic.Raw F))
    (expected : AffinePointArithmetic.Raw F) (same : fullAgreement result expected = true) :
    xAgreement result expected = true := by
  rw [(full_agreement_iff result expected).1 same]
  simp only [xAgreement, Option.map_some, decide_true]

omit [Field F] in
theorem rejected_never_full_agrees (expected : AffinePointArithmetic.Raw F) :
    fullAgreement none expected = false := by simp [fullAgreement]

omit [Field F] in
theorem rejected_never_x_agrees (expected : AffinePointArithmetic.Raw F) :
    xAgreement none expected = false := by simp [xAgreement]

omit [Field F] in
theorem returned_infinity_full_agrees :
    fullAgreement (some none : Option (AffinePointArithmetic.Raw F)) none = true := by
  simp only [fullAgreement, decide_true]

omit [Field F] in
theorem returned_infinity_x_agrees :
    xAgreement (some none : Option (AffinePointArithmetic.Raw F)) none = true := by
  simp only [xAgreement, Option.map_some, decide_true]

theorem normalized_run_exact (input : Point Nat) (scalar : Nat)
    (valid : P256ScalarComplete.Valid input scalar) :
    normalizedRun (F := F) input scalar =
      some (P256ObservationCoordinates.normalize (P256ScalarRaw.runIntegers input (unpack scalar))) := by
  obtain ⟨output, done, _, raw, _⟩ := P256ScalarComplete.accepted_result input scalar valid
  simp only [normalizedRun, done, Option.map_some, raw]

theorem normalized_run_rejection_iff (input : Point Nat) (scalar : Nat) :
    normalizedRun (F := F) input scalar = none ↔ ¬ P256ScalarComplete.Valid input scalar := by
  rw [← P256ScalarComplete.rejection_exact input scalar]
  simp only [normalizedRun, Option.map_eq_none_iff]

theorem full_run_agreement_iff (b : F) (input : Point Nat) (scalar : Nat)
    (expected : (AffinePointArithmetic.curve (-3) b).Point) :
    fullAgreement (normalizedRun input scalar) (AffinePointArithmetic.encode expected) = true ↔
      P256ScalarComplete.Valid input scalar ∧
        Rep b (P256ScalarRaw.runIntegers input (unpack scalar)) expected := by
  by_cases valid : P256ScalarComplete.Valid input scalar
  · rw [normalized_run_exact input scalar valid]
    simp only [fullAgreement, decide_eq_true_eq, Option.some.injEq, valid, true_and]
    rfl
  · rw [(normalized_run_rejection_iff input scalar).2 valid, rejected_never_full_agrees]
    simp only [Bool.false_eq_true, valid, false_and]

theorem x_run_agreement_iff (input : Point Nat) (scalar : Nat)
    (expected : AffinePointArithmetic.Raw F) :
    xAgreement (normalizedRun input scalar) expected = true ↔
      P256ScalarComplete.Valid input scalar ∧
        xCoordinate (P256ObservationCoordinates.normalize (P256ScalarRaw.runIntegers input (unpack scalar))) =
          xCoordinate expected := by
  by_cases valid : P256ScalarComplete.Valid input scalar
  · rw [normalized_run_exact input scalar valid]
    simp only [xAgreement, Option.map_some, decide_eq_true_eq,
      Option.some.injEq, valid, true_and]
  · rw [(normalized_run_rejection_iff input scalar).2 valid, rejected_never_x_agrees]
    simp only [Bool.false_eq_true, valid, false_and]

omit [Field F] in
theorem finite_x_comparison_ignores_ordinate (x y z : F) :
    xAgreement (some (some (x, y))) (some (x, z)) = true := by
  simp only [xAgreement, Option.map_some, xCoordinate, decide_true]

omit [Field F] in
theorem finite_full_comparison_detects_ordinate (x y z : F) (different : y ≠ z) :
    fullAgreement (some (some (x, y))) (some (x, z)) = false := by
  simp [fullAgreement, different]

theorem known_log_expected_value (b : F)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (known secret : Nat) :
    (known : Int) • ((secret : Int) • base) = (secret : Int) • ((known : Int) • base) := by
  rw [smul_smul, smul_smul, mul_comm]

theorem known_log_full_comparison_exact (b : F) (input : Point Nat)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (known secret : Nat) :
    fullAgreement (normalizedRun input secret)
        (AffinePointArithmetic.encode ((known : Int) • ((secret : Int) • base))) =
      fullAgreement (normalizedRun input secret)
        (AffinePointArithmetic.encode ((secret : Int) • ((known : Int) • base))) := by
  rw [known_log_expected_value]

theorem known_log_x_comparison_exact (b : F) (input : Point Nat)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (known secret : Nat) :
    xAgreement (normalizedRun input secret)
        (AffinePointArithmetic.encode ((known : Int) • ((secret : Int) • base))) =
      xAgreement (normalizedRun input secret)
        (AffinePointArithmetic.encode ((secret : Int) • ((known : Int) • base))) := by
  rw [known_log_expected_value]

variable [CharP F prime]

theorem checked_full_agreement (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (valid : P256ScalarComplete.Valid input scalar)
    (checked : P256ScalarGroupComplete.check input (unpack scalar) = true)
    (represents : Rep b input P) :
    fullAgreement (normalizedRun input scalar)
      (AffinePointArithmetic.encode ((scalar : Int) • P)) = true := by
  obtain ⟨output, done, _, represented⟩ :=
    P256ScalarGroupComplete.complete_api_group b input P scalar valid checked represents
  rw [full_agreement_iff]
  simpa only [normalizedRun, done, Option.map_some, P256ObservationCoordinates.normalize] using congrArg some represented

theorem checked_x_agreement (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (valid : P256ScalarComplete.Valid input scalar)
    (checked : P256ScalarGroupComplete.check input (unpack scalar) = true)
    (represents : Rep b input P) :
    xAgreement (normalizedRun input scalar)
      (AffinePointArithmetic.encode ((scalar : Int) • P)) = true :=
  full_implies_x_agreement _ _ (checked_full_agreement b input P scalar valid checked represents)

theorem observed_full_failure_requires_failed_check (b : F) (input : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (scalar : Nat)
    (valid : P256ScalarComplete.Valid input scalar) (represents : Rep b input P)
    (failure : fullAgreement (normalizedRun input scalar)
      (AffinePointArithmetic.encode ((scalar : Int) • P)) = false) :
    P256ScalarGroupComplete.check input (unpack scalar) = false := by
  cases check : P256ScalarGroupComplete.check input (unpack scalar) with
  | false => rfl
  | true =>
      have clear := checked_full_agreement b input P scalar valid check represents
      rw [failure] at clear
      cases clear

theorem scalar_zero_normalizes_to_infinity (input : Point Nat)
    (within : P256TableRaw.IntegerBound input) :
    normalizedRun (F := F) input 0 = some none := by
  have zeroWords : unpack 0 = P256ScalarZero.zeroScalar := by
    simp [unpack, P256ScalarZero.zeroScalar]
  have rawZero : P256ScalarRaw.runIntegers input (unpack 0) = P256ScalarSelection.zero := by
    rw [P256ScalarRaw.runIntegers, zeroWords, P256ScalarZero.complete_integer_zero]
  rw [normalized_run_exact input 0 ⟨within, by have positive := prime_lt_limb; have positiveP := prime_pos; omega⟩, rawZero]
  exact congrArg some ((normalize_infinity_iff _).2 (by decide))

theorem infinity_input_normalizes_to_infinity (input : Point Nat) (scalar : Nat)
    (valid : P256ScalarComplete.Valid input scalar) (zero : input.z % prime = 0) :
    normalizedRun (F := F) input scalar = some none := by
  rw [normalized_run_exact input scalar valid]
  apply congrArg some
  apply (normalize_infinity_iff _).2
  exact P256ScalarInfinityLoop.complete_infinity (F := F) input valid.1 zero (unpack scalar)

theorem known_log_full_observation (b : F) (input : Point Nat)
    (base : (AffinePointArithmetic.curve (-3) b).Point) (known secret : Nat)
    (valid : P256ScalarComplete.Valid input secret)
    (checked : P256ScalarGroupComplete.check input (unpack secret) = true)
    (represents : Rep b input ((known : Int) • base)) :
    fullAgreement (normalizedRun input secret)
      (AffinePointArithmetic.encode ((known : Int) • ((secret : Int) • base))) = true := by
  rw [known_log_expected_value]
  exact checked_full_agreement b input _ secret valid checked represents

theorem checked_signed_step_observation (b : F) (table : List (Point Nat))
    (tableBound : ∀ value ∈ table, P256TableRaw.IntegerBound value)
    (point : Point Nat) (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound point) (magnitude sign zeroFlag : Nat)
    (checked : P256ScalarStepDomain.check table point magnitude sign zeroFlag = true)
    (represents : Rep b point P) (selected : Rep b (P256ScalarSelection.rawSelect table magnitude) Q) :
    fullMatch (P256ScalarAlgebra.calculate (P256ScalarRaw.integers table)
        point magnitude sign zeroFlag).output
      (AffinePointArithmetic.encode
        (if zeroFlag % P256SimdLane.laneRadix = 0 then
          (if sign % radix = 0 then Q else -Q) else
          if magnitude % P256SimdLane.laneRadix = 0 then 32 • P else
            32 • P + (if sign % radix = 0 then Q else -Q))) = true := by
  rw [full_match_group_iff]
  exact P256ScalarStepDomain.output_group b table tableBound point P Q within
    magnitude sign zeroFlag checked represents selected

end Cryptopals.P256ScalarObservation

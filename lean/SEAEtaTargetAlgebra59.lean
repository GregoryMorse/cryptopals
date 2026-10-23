import Mathlib.Tactic

set_option autoImplicit false

/-! Algebra of the guarded eta-derived fourth-weight target formula.
The derivatives are the Ramanujan expressions, not independently supplied
values. The identities hold in every field of characteristic other than
two or three, so they also apply after legitimate finite-field reduction. -/
namespace Cryptopals.SEAEtaTargetAlgebra59

variable {F : Type*} [Field F] [NeZero (2 : F)] [NeZero (3 : F)]

def ratioDerivative (source2 source4 source6 difference differenceDot : F) : F :=
  (((source2 * source6 - source4 ^ 2) / 2) * (source4 * difference) -
    source6 * (((source2 * source4 - source6) / 3) * difference +
      source4 * differenceDot)) / (source4 * difference) ^ 2

theorem source_ratio_log_identity (source2 source4 source6 difference differenceDot : F)
    (fourNonzero : source4 ≠ 0) (sixNonzero : source6 ≠ 0)
    (differenceNonzero : difference ≠ 0) :
    12 * ratioDerivative source2 source4 source6 difference differenceDot /
        (source6 / (source4 * difference)) +
        6 * source4 ^ 2 / source6 - 4 * source6 / source4 =
      2 * source2 - 12 * differenceDot / difference := by
  unfold ratioDerivative
  field_simp [fourNonzero, sixNonzero, differenceNonzero, NeZero.ne (2 : F), NeZero.ne (3 : F)]
  ring

def fourthTarget (source2 source4 source6 target2 target4 level : F) : F :=
  let difference := source2 - target2 / level
  let differenceDot := (source2 ^ 2 - source4) / 12 -
    (target2 ^ 2 - target4) / (12 * level ^ 2)
  let ratio := source6 / (source4 * difference)
  let ratioDot := ratioDerivative source2 source4 source6 difference differenceDot
  (source4 - difference *
    (12 * ratioDot / ratio + 6 * source4 ^ 2 / source6 - 4 * source6 / source4) +
      difference ^ 2) / level ^ 2

/-- Once E0's source derivative is identified with its Ramanujan ratio
derivative, the guarded fourth-weight expression has this exact target.
The outer level^2 divisor leaves a level^4 normalization, which the hosts
undo when constructing the actual target a4. -/
theorem fourth_target_correct (source2 source4 source6 target2 target4 level : F)
    (fourNonzero : source4 ≠ 0) (sixNonzero : source6 ≠ 0)
    (levelNonzero : level ≠ 0)
    (differenceNonzero : source2 - target2 / level ≠ 0) :
    fourthTarget source2 source4 source6 target2 target4 level = target4 / level ^ 4 := by
  have twelveNonzero : (12 : F) ≠ 0 := by
    have factored := mul_ne_zero (NeZero.ne (3 : F)) (pow_ne_zero 2 (NeZero.ne (2 : F)))
    convert factored using 1
    ring
  let difference := source2 - target2 / level
  let differenceDot := (source2 ^ 2 - source4) / 12 -
    (target2 ^ 2 - target4) / (12 * level ^ 2)
  have differenceNotZero : difference ≠ 0 := differenceNonzero
  change (source4 - difference *
      (12 * ratioDerivative source2 source4 source6 difference differenceDot /
          (source6 / (source4 * difference)) +
        6 * source4 ^ 2 / source6 - 4 * source6 / source4) + difference ^ 2) /
          level ^ 2 = _
  rw [source_ratio_log_identity source2 source4 source6 difference differenceDot
    fourNonzero sixNonzero differenceNonzero]
  calc
    (source4 - difference * (2 * source2 - 12 * differenceDot / difference) +
        difference ^ 2) / level ^ 2 =
        (source4 - 2 * source2 * difference + 12 * differenceDot + difference ^ 2) /
          level ^ 2 := by
      field_simp [differenceNotZero, levelNonzero]
      ring
    _ = target4 / level ^ 4 := by
      dsimp only [difference, differenceDot]
      field_simp [levelNonzero, twelveNonzero]
      ring

theorem target_a4_scaling (source2 source4 source6 target2 target4 level : F)
    (fourNonzero : source4 ≠ 0) (sixNonzero : source6 ≠ 0)
    (levelNonzero : level ≠ 0)
    (differenceNonzero : source2 - target2 / level ≠ 0) :
    -3 * level ^ 4 * fourthTarget source2 source4 source6 target2 target4 level =
      -3 * target4 := by
  rw [fourth_target_correct source2 source4 source6 target2 target4 level
    fourNonzero sixNonzero levelNonzero differenceNonzero]
  field_simp [levelNonzero]

end Cryptopals.SEAEtaTargetAlgebra59

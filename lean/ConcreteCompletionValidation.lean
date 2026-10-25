import ConcreteCanonicalResidueCompletion

set_option autoImplicit false

/-! The computed short-coordinate verification is equivalent to the actual
integer x-only ladder check on the full published canonical scalar range.
The identity/zero-encoding branch is discharged explicitly. -/
namespace Cryptopals.ConcreteCompletionValidation

open Cryptopals.ConcreteCurve
open Cryptopals.ConcreteChallenge60Sign
open Cryptopals.ConcreteCanonicalResidueCompletion

private instance : Fact (Nat.Prime modulus) := ⟨PrattField.published_field_prime_literal⟩

theorem public_bounded (value : Nat) : publicCoordinate value < modulus := by
  rw [publicCoordinate, ProjectiveIntegerLadder.ladder_value]
  exact ZMod.val_lt _

theorem public_zero : publicCoordinate 0 = 0 := by
  have law := ConcreteProjectiveIntegerLadder.base_scalar_value 0 128 (by decide)
  simpa only [publicCoordinate, zero_nsmul, MontgomeryLadder.groupX, Option.getD_none, ZMod.val_zero] using law

theorem public_nonzero (value : Nat) (positive : 0 < value) (within : value < period) : publicCoordinate value ≠ 0 := by
  have law := ConcreteProjectiveIntegerLadder.base_scalar_field value 128 (public_scalar_width value within)
  have nonzero := montgomery_scalar_nonzero value positive within
  cases pointEq : value • publishedMontgomeryBase with
  | zero => exact (nonzero pointEq).elim
  | some u y valid =>
      have publicField : (publicCoordinate value : F) = u := by
        simpa only [publicCoordinate, pointEq, MontgomeryLadder.groupX, Option.getD_some] using law
      have yNonzero := ConcreteChallenge60ScalarGeometry.scalar_finite_nonvertical value positive within u y valid pointEq
      have square := (MontgomeryLadder.curve_equation_iff (534 : F) u y).1 valid.1
      intro zero
      rw [zero, Nat.cast_zero] at publicField
      rw [← publicField, MontgomeryLadder.rhs] at square
      have yZero : y = 0 := by simpa using square
      exact yNonzero yZero

theorem short_normalization_injective (left right : Nat) (hl : left < modulus) (hr : right < modulus) :
    AffineCanonicalCoordinates.normalize modulus ((left : Int) + 178) =
      AffineCanonicalCoordinates.normalize modulus ((right : Int) + 178) ↔ left = right := by
  constructor
  · intro same
    have fields := congrArg (fun value : Nat => (value : ZMod modulus)) same
    simp only [IntegerCurveCoordinates.normalize_field, Int.cast_add, Int.cast_natCast, Int.cast_ofNat] at fields
    exact CanonicalRootSigns.canonical_equal modulus left right hl hr (add_right_cancel fields)
  · rintro rfl
    rfl

theorem integer_public_check_iff (value candidate : Nat) (positive : 0 < value) (within : value < period)
    (candidateWithin : candidate < period) :
    CanonicalPointSigns.coordinate modulus (-95051) 11279326 (candidate • base) =
      some (AffineCanonicalCoordinates.normalize modulus (shortInput value)) ↔
        publicCoordinate candidate = publicCoordinate value := by
  by_cases zero : candidate = 0
  · subst candidate
    simp only [zero_nsmul, CanonicalPointSigns.coordinate, reduceCtorEq, public_zero, false_iff]
    exact (public_nonzero value positive within).symm
  · rw [public_short_coordinate candidate (by omega) candidateWithin, Option.some.injEq]
    exact short_normalization_injective _ _ (public_bounded candidate) (public_bounded value)

theorem completion_passes_integer_check (value : Nat) (residues : List Nat)
    (proposals : CPoint → Nat → Option Nat) (candidate : Nat)
    (positive : 0 < value) (within : value < period)
    (canonical : ∀ residue ∈ residues, residue < stride)
    (found : (finish value residues proposals).1 = some candidate) :
    candidate < period ∧ publicCoordinate candidate = publicCoordinate value := by
  have result := CanonicalResidueCompletion.complete_sound modulus (-95051) 11279326
    base period stride (shortInput value) residues proposals candidate stride_positive canonical stride_safe found
  exact ⟨result.1, (integer_public_check_iff value candidate positive within result.1).1 result.2⟩

end Cryptopals.ConcreteCompletionValidation

import SEAComplexLatticeScaling
import SEAComplexLatticeEisensteinBase
import SEAComplexExceptionalScale
import Mathlib.Tactic

set_option autoImplicit false

/-! The exceptional SEA quotient has periods `(1/ell, τ)`. Multiplication
by `ell` identifies that lattice with `(1, ell*τ)`, so its Weierstrass
invariants follow from the proved standard-period normalization. -/
namespace Cryptopals.SEAComplexExceptionalEisenstein

open SEAComplexLatticeEisenstein
open SEAComplexLatticeScaling
open SEAComplexLatticeEisensteinBase
open SEAComplexExceptionalScale
open SEAComplexExceptionalPeriodEquality
open SEAComplexPeriodPair

theorem exceptional_coordinates_scaled (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (v : Fin 2 → ℤ) :
    ((integerPairEquiv
      (basePeriodPair (scaledExceptionalParameter τ ell)) v :
        (basePeriodPair (scaledExceptionalParameter τ ell)).lattice) : ℂ) =
      (ell : ℂ) *
        ((integerPairEquiv (exceptionalPeriodPair τ ell) v :
          (exceptionalPeriodPair τ ell).lattice) : ℂ) := by
  simp only [integerPairEquiv_coe]
  change (v 1 : ℂ) * 1 + (v 0 : ℂ) * ((ell : ℂ) * τ) =
    (ell : ℂ) * ((v 1 : ℂ) * (1 / (ell : ℂ)) + (v 0 : ℂ) * τ)
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  field_simp

theorem exceptional_G_scale (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (k : ℕ) :
    (exceptionalPeriodPair τ ell).G k =
      (ell : ℂ) ^ k *
        (basePeriodPair (scaledExceptionalParameter τ ell)).G k := by
  have nonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  exact G_scale_of_coordinate_map
    (exceptionalPeriodPair τ ell)
    (basePeriodPair (scaledExceptionalParameter τ ell))
    ell nonzero (exceptional_coordinates_scaled τ ell) k

theorem exceptional_g₂_normalized (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    (exceptionalPeriodPair τ ell).g₂ =
      12 * ((ell : ℂ) ^ 2 * ((Real.pi : ℂ) ^ 2 / 3)) ^ 2 *
        ModularForm.E₄ (scaledExceptionalParameter τ ell) := by
  calc
    (exceptionalPeriodPair τ ell).g₂ =
        60 * (exceptionalPeriodPair τ ell).G 4 := rfl
    _ = 60 * ((ell : ℂ) ^ 4 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).G 4) := by
      rw [exceptional_G_scale]
    _ = (ell : ℂ) ^ 4 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).g₂ := by
      rw [PeriodPair.g₂]
      ring
    _ = _ := by
      rw [base_g₂_normalized]
      ring

theorem exceptional_g₃_normalized (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    (exceptionalPeriodPair τ ell).g₃ =
      8 * ((ell : ℂ) ^ 2 * ((Real.pi : ℂ) ^ 2 / 3)) ^ 3 *
        ModularForm.E₆ (scaledExceptionalParameter τ ell) := by
  calc
    (exceptionalPeriodPair τ ell).g₃ =
        140 * (exceptionalPeriodPair τ ell).G 6 := rfl
    _ = 140 * ((ell : ℂ) ^ 6 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).G 6) := by
      rw [exceptional_G_scale]
    _ = (ell : ℂ) ^ 6 *
        (basePeriodPair (scaledExceptionalParameter τ ell)).g₃ := by
      rw [PeriodPair.g₃]
      ring
    _ = _ := by
      rw [base_g₃_normalized]
      ring

end Cryptopals.SEAComplexExceptionalEisenstein

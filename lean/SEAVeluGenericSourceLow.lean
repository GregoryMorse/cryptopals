import SEAElkiesActualInvariantDifferential
import SEAElkiesActualSourceYCells
import SEAElkiesOdeLow

set_option autoImplicit false

/-! Low invariant-source cells over an arbitrary field. The finite
denominator condition states exactly which cells of the truncated inverse
parameter need division; it follows automatically for extensions of
`ZMod p` when `2d+1 < p`. -/
namespace Cryptopals.SEAVeluGenericSourceLow

open SEAElkiesActualInvariantDifferential SEAElkiesActualWpUnit
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesEvenParameter SEAVeluSourceDifferentialCells
open SEAElkiesEvenOde SEAElkiesOdeLow

variable {F : Type*} [Field F]

theorem source_y_four_six_at_limit
    (a b : F) (limit : Nat) (long : 6 < limit)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < limit, ((i + 1 : Nat) : F) ≠ 0) :
    let U := actualWpUnit a b limit (by omega)
    let C0 := invariantYUnit a b limit (by omega)
    PowerSeries.coeff 4 C0 = -PowerSeries.coeff 2 U ∧
      PowerSeries.coeff 6 C0 =
        -(2 * PowerSeries.coeff 3 U) := by
  let U := actualWpUnit a b limit (by omega)
  let B := invariantXUnit a b limit (by omega)
  let C0 := invariantYUnit a b limit (by omega)
  have h4 := actual_invariant_differential_prefix
    a b limit twoNonzero (by omega) denominators 4 (by omega)
  have h6 := actual_invariant_differential_prefix
    a b limit twoNonzero (by omega) denominators 6 (by omega)
  dsimp only at h4 h6
  have h := SEAVeluSourceDifferentialCells.source_y_four_six
    B C0 twoNonzero h4 h6
  have hwp := actual_wp_unit_lift a b limit twoNonzero
    (by omega)
  change evenSubstitution U = B at hwp
  rw [← hwp] at h
  simpa only [even_substitution_coefficient, Nat.reduceMod, ite_true,
    Nat.reduceDiv] using h

theorem source_y_four_six
    (a b : F) (d : Nat) (degree : 2 < d)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let C0 := invariantYUnit a b (2 * d + 1) (by omega)
    PowerSeries.coeff 4 C0 = -PowerSeries.coeff 2 U ∧
      PowerSeries.coeff 6 C0 =
        -(2 * PowerSeries.coeff 3 U) := by
  exact source_y_four_six_at_limit a b (2 * d + 1) (by omega)
    twoNonzero denominators

theorem source_second_coefficient_at_limit
    (a b : F) (limit : Nat) (long : 6 < limit)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < limit, ((i + 1 : Nat) : F) ≠ 0) :
    (5 : F) *
      PowerSeries.coeff 2 (actualWpUnit a b limit (by omega)) =
        -a := by
  let U := actualWpUnit a b limit (by omega)
  apply ode_second_coefficient U a b
  · simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b limit (by omega)
  · exact SEAElkiesLowOrder.actual_wp_unit_first_zero a b
      limit (by omega)
  · exact actual_even_ode_prefix a b limit twoNonzero
      (by omega) denominators 2 (by omega)

theorem source_second_coefficient
    (a b : F) (d : Nat) (degree : 2 < d)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0) :
    (5 : F) *
      PowerSeries.coeff 2 (actualWpUnit a b (2 * d + 1) (by omega)) =
        -a := by
  exact source_second_coefficient_at_limit a b (2 * d + 1) (by omega)
    twoNonzero denominators

theorem source_third_coefficient_at_limit
    (a b : F) (limit : Nat) (long : 6 < limit)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < limit, ((i + 1 : Nat) : F) ≠ 0) :
    (7 : F) *
      PowerSeries.coeff 3 (actualWpUnit a b limit (by omega)) =
        -b := by
  let U := actualWpUnit a b limit (by omega)
  apply ode_third_coefficient U a b
  · simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b limit (by omega)
  · exact SEAElkiesLowOrder.actual_wp_unit_first_zero a b
      limit (by omega)
  · exact actual_even_ode_prefix a b limit twoNonzero
      (by omega) denominators 3 (by omega)

theorem source_third_coefficient
    (a b : F) (d : Nat) (degree : 2 < d)
    (twoNonzero : (2 : F) ≠ 0)
    (denominators : ∀ i < 2 * d + 1, ((i + 1 : Nat) : F) ≠ 0) :
    (7 : F) *
      PowerSeries.coeff 3 (actualWpUnit a b (2 * d + 1) (by omega)) =
        -b := by
  exact source_third_coefficient_at_limit a b (2 * d + 1) (by omega)
    twoNonzero denominators

end Cryptopals.SEAVeluGenericSourceLow

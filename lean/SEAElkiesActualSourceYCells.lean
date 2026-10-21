import SEAElkiesActualInvariantDifferential
import SEAElkiesActualWpUnit
import SEAVeluSourceDifferentialCells

set_option autoImplicit false

/-! The source invariant differential determines its ordinate cells
through degree six in the finite characteristic-safe prefix. -/
namespace Cryptopals.SEAElkiesActualSourceYCells

open SEAElkiesActualInvariantDifferential SEAElkiesActualWpUnit
open SEAElkiesInvariantXUnit SEAElkiesInvariantCurveEquation
open SEAElkiesEvenParameter SEAVeluSourceDifferentialCells

theorem actual_source_y_four_six
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
    PowerSeries.coeff 4 C₀ = -PowerSeries.coeff 2 U ∧
      PowerSeries.coeff 6 C₀ =
        -(2 * PowerSeries.coeff 3 U) := by
  let U := actualWpUnit a b (2 * d + 1) (by omega)
  let B := invariantXUnit a b (2 * d + 1) (by omega)
  let C₀ := invariantYUnit a b (2 * d + 1) (by omega)
  have h2 : (2 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp hz
    have le : p ≤ 2 := Nat.le_of_dvd (by decide) dvd
    omega
  have h4 := actual_invariant_zmod_differential_prefix
    p d (by omega) bound a b 4 (by omega)
  have h6 := actual_invariant_zmod_differential_prefix
    p d (by omega) bound a b 6 (by omega)
  dsimp only at h4 h6
  have h := source_y_four_six B C₀ h2 h4 h6
  have hwp := actual_wp_unit_lift a b (2 * d + 1) h2 (by omega)
  change evenSubstitution U = B at hwp
  rw [← hwp] at h
  simpa only [even_substitution_coefficient, Nat.reduceMod, ite_true,
    Nat.reduceDiv] using h

end Cryptopals.SEAElkiesActualSourceYCells

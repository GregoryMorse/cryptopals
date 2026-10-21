import SEAElkiesActualWpUnit
import SEAElkiesLowOrder
import SEAVeluXLeading

set_option autoImplicit false

/-! The actual normalized cyclic Vélu x-unit begins `1 + 0·t` in
the invariant parameter `t=z²`. -/
namespace Cryptopals.SEAElkiesActualVeluXLow

open PowerSeries SEAElkiesActualWpUnit SEAElkiesLowOrder
open SEAVeluPairLocalExpansion SEAVeluXLeading

theorem actual_normalized_velu_x_low
    {F : Type*} [Field F] (a b : F) (d : ℕ)
    (roots : List F) :
    let U := actualWpUnit a b (2 * d + 1) (by omega)
    coeff 0 (normalizedVeluX a b U roots) = 1 ∧
      coeff 1 (normalizedVeluX a b U roots) = 0 := by
  dsimp only
  have h0 := normalized_velu_x_low a b
    (actualWpUnit a b (2 * d + 1) (by omega)) roots 0 (by omega)
  have h1 := normalized_velu_x_low a b
    (actualWpUnit a b (2 * d + 1) (by omega)) roots 1 (by omega)
  constructor
  · rw [h0]
    simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
      actual_wp_unit_constant a b (2 * d + 1) (by omega)
  · rw [h1]
    exact actual_wp_unit_first_zero a b (2 * d + 1) (by omega)

end Cryptopals.SEAElkiesActualVeluXLow

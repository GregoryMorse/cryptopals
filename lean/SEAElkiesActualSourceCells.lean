import SEAElkiesActualFunctionFieldLift
import SEAElkiesWpHostBridge

set_option autoImplicit false

/-! The genuine source Laurent coordinate uses exactly the coefficient
stream consumed by the manual Schoof–Elkies–Atkin host recurrence. -/
namespace Cryptopals.SEAElkiesActualSourceCells

open SEAElkiesActualFunctionFieldLift SEAElkiesActualZTranscendence
open SEAElkiesEvenLaurent SEAElkiesActualWpUnit SEAElkiesWpHostBridge

theorem source_x_even_cell
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) (k : ℕ) :
    (sourceX p d a b).coeff ((2 * k : ℕ) : ℤ) =
      actualSourceCoefficients a b (2 * d + 1) (by omega) k := by
  change
    ((HahnSeries.single (-2) 1 : LaurentSeries (ZMod p)) *
      (SEAElkiesInvariantXUnit.invariantXUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p))).coeff ((2 * k : ℕ) : ℤ) = _
  rw [actual_source_z_x_eq_even_laurent p d characteristic a b]
  have hindex : (((2 * k : ℕ) : ℤ) : ℤ) = 2 * (k : ℤ) := by omega
  rw [hindex, evenLaurent_coeff_double]
  change
    ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
      (actualWpUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p))).coeff (k : ℤ) =
      PowerSeries.coeff (k + 1)
        (actualWpUnit a b (2 * d + 1) (by omega))
  rw [HahnSeries.coeff_single_mul]
  simp only [one_mul]
  have hshift : (k : ℤ) - (-1) = ((k + 1 : ℕ) : ℤ) := by omega
  rw [hshift, LaurentSeries.coeff_coe_powerSeries]

end Cryptopals.SEAElkiesActualSourceCells

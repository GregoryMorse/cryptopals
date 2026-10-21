import Mathlib.RingTheory.LaurentSeries
import Mathlib.Tactic

set_option autoImplicit false

namespace Cryptopals.SEAVeluNormalizedXCells

/-- A normalized power-series cell is the corresponding Laurent cell
of the underlying coordinate, shifted by its pole order two. -/
theorem normalized_x_even_cell
    {F : Type*} [Field F] (A : PowerSeries F)
    (x : LaurentSeries F)
    (hx : (HahnSeries.single 2 1 : LaurentSeries F) * x =
      (A : LaurentSeries F)) (k : ℕ) :
    PowerSeries.coeff (2 * k + 2) A = x.coeff (2 * k : ℤ) := by
  have h := congrArg
    (fun q : LaurentSeries F => q.coeff ((2 * k + 2 : ℕ) : ℤ)) hx
  rw [HahnSeries.coeff_single_mul] at h
  simp only [one_mul, PowerSeries.coeff_coe] at h
  have hindex : ((2 * k + 2 : ℕ) : ℤ) - 2 = (2 * k : ℕ) := by omega
  rw [hindex] at h
  exact h.symm

end Cryptopals.SEAVeluNormalizedXCells

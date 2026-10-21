import SEAElkiesActualZKernelUnit
import Mathlib.RingTheory.PowerSeries.Inverse
import Mathlib.Tactic

set_option autoImplicit false

/-! A regular Laurent error divided by a pole-order-`2d` kernel begins
at order `2d`. The normalized kernel unit supplies the inverse entirely
inside the power-series ring. -/
namespace Cryptopals.SEAElkiesZKernelQuotient

theorem quotient_by_pole_cleared_unit
    {F : Type*} [Field F] (K : LaurentSeries F)
    (S T : PowerSeries F) (d : ℕ)
    (unit : PowerSeries.constantCoeff S ≠ 0)
    (cleared : (HahnSeries.single 2 1 : LaurentSeries F) ^ d * K =
      (S : LaurentSeries F)) :
    (T : LaurentSeries F) / K =
      (HahnSeries.single 2 1 : LaurentSeries F) ^ d *
        ((T * S⁻¹ : PowerSeries F) : LaurentSeries F) := by
  have mapped := congrArg (fun q : PowerSeries F => (q : LaurentSeries F))
    (PowerSeries.mul_inv_cancel S unit)
  simp only [PowerSeries.coe_mul, PowerSeries.coe_one] at mapped
  have coeInv : ((S⁻¹ : PowerSeries F) : LaurentSeries F) =
      (S : LaurentSeries F)⁻¹ := eq_inv_of_mul_eq_one_right mapped
  have hs : (S : LaurentSeries F) ≠ 0 := by
    intro hz
    have hc := congrArg (fun q : LaurentSeries F => q.coeff 0) hz
    have hc0 : PowerSeries.constantCoeff S = 0 := by
      simpa [PowerSeries.coeff_coe,
        PowerSeries.coeff_zero_eq_constantCoeff_apply] using hc
    exact unit hc0
  have ht : (HahnSeries.single 2 1 : LaurentSeries F) ^ d ≠ 0 := by
    simp
  have hK : K = (S : LaurentSeries F) /
      (HahnSeries.single 2 1 : LaurentSeries F) ^ d := by
    apply (eq_div_iff ht).mpr
    simpa [mul_comm] using cleared
  rw [hK, PowerSeries.coe_mul, coeInv]
  field_simp [hs, ht]

end Cryptopals.SEAElkiesZKernelQuotient

import SEAElkiesActualVeluYNormalized
import SEAElkiesSourceYLeading
import SEAVeluYPositiveCoeff

set_option autoImplicit false

/-! The genuine Vélu ordinate has the short-Weierstrass leading pattern
in the actual invariant-parameter Laurent completion. -/
namespace Cryptopals.SEAElkiesActualVeluYLeading

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift
open SEAElkiesActualVeluYNormalized SEAElkiesSourceYLeading
open SEAVeluYPositiveCoeff WeierstrassCurve.Affine

theorem actual_velu_y_leading_four
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (n : ℕ) (low : n < 4) :
    letI := cyclicFintype point d order
    (sourceFunctionFieldLift p d characteristic a b
      (veluY (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
        ((n : ℤ) - 3) =
      if n = 0 then -1 else 0 := by
  obtain ⟨V, hY⟩ := actual_velu_y_positive_correction
    p d characteristic a b point order
  rw [hY, HahnSeries.coeff_add]
  have hlow : (n : ℤ) - 3 ≤ 0 := by omega
  rw [positive_correction_coeff_zero V _ hlow, add_zero]
  exact source_y_leading_four p d a b n low

end Cryptopals.SEAElkiesActualVeluYLeading

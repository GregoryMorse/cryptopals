import SEAElkiesActualVeluHostCells
import SEAElkiesActualSourceCells

set_option autoImplicit false

/-! The normalized finite Vélu quotient supplies the target stream in the
same indexing as the Python and C# Elkies recovery loops. This does not
identify an eta-selected curve with that quotient. -/
namespace Cryptopals.SEAElkiesActualQuotientCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualFunctionFieldLift SEAElkiesActualVeluHostCells
open SEAElkiesActualSourceCells SEAElkiesWpHostBridge
open SEAElkiesCanonicalQuotient SEAElkiesDerivativePrefix
open WeierstrassCurve.Affine

noncomputable def actualQuotientCoefficients
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) (k : ℕ) : ZMod p := by
  let _ := cyclicFintype point d order
  exact (sourceFunctionFieldLift p d characteristic a b
    (veluX (shortCurve a b) (AddSubgroup.zmultiples point))).coeff
      ((2 * k : ℕ) : ℤ)

theorem actual_quotient_positive_target_equation
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1)
    (k : ℕ) (positive : 0 < k) (within : k < d) :
    (2 : ZMod p) * PowerSeries.coeff k
        (evenSecondLogOperator
          (cyclicLogDerivative p d a b point
            (actualSourceCoefficients a b (2 * d + 1) (by omega)))) =
      ((2 * d + 1 : ℕ) : ZMod p) *
          actualSourceCoefficients a b (2 * d + 1) (by omega) k -
        actualQuotientCoefficients p d (by omega) a b point order k := by
  let _ := cyclicFintype point d order
  have h := actual_velu_x_host_even_cell
    p d degree bound a b point order k within
  dsimp only at h
  change _ = _ - _ at h
  unfold actualQuotientCoefficients
  change _ = _ - _
  have hsource := source_x_even_cell p d (by omega) a b k
  have hsum :
      ((2 : LaurentSeries (ZMod p)) *
        (∑ i : Fin d, HahnSeries.C (Point.xCoord (halfPoint point d i)))).coeff
          ((2 * k : ℕ) : ℤ) = 0 := by
    change (HahnSeries.C (2 : ZMod p) *
      (∑ i : Fin d, HahnSeries.C (Point.xCoord (halfPoint point d i)) :
        LaurentSeries (ZMod p))).coeff ((2 * k : ℕ) : ℤ) = 0
    rw [HahnSeries.C_mul_eq_smul, HahnSeries.coeff_smul]
    simp [HahnSeries.coeff_sum, HahnSeries.C_apply,
      Nat.ne_of_gt positive]
  rw [HahnSeries.coeff_sub, hsum, sub_zero] at h
  have hscale :
      (((2 * d + 1 : ℕ) : LaurentSeries (ZMod p)) *
        sourceX p d a b).coeff ((2 * k : ℕ) : ℤ) =
      ((2 * d + 1 : ℕ) : ZMod p) *
        (sourceX p d a b).coeff ((2 * k : ℕ) : ℤ) := by
    change (HahnSeries.C (((2 * d + 1 : ℕ) : ZMod p)) *
      sourceX p d a b).coeff ((2 * k : ℕ) : ℤ) = _
    rw [HahnSeries.C_mul_eq_smul, HahnSeries.coeff_smul, smul_eq_mul]
  rw [hscale, hsource] at h
  linear_combination h

end Cryptopals.SEAElkiesActualQuotientCells

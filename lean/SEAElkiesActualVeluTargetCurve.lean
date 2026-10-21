import SEAElkiesActualVeluShort
import SEAElkiesActualVeluXYCells
import SEAVeluTargetCoeffFromXY
import SEAElkiesActualVeluLocalCells
import SEAElkiesActualVeluTargetX

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Identify the two remaining coefficients of the *actual* cyclic Vélu
quotient, first with its host coordinate cells and then with the
classical finite root sums. -/
namespace Cryptopals.SEAElkiesActualVeluTargetCurve

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualWpUnit SEAElkiesActualVeluShort
open SEAElkiesActualVeluXYCells SEAElkiesActualVeluLocalCells
open SEAElkiesActualQuotientCells SEAElkiesActualVeluTargetX
open SEAElkiesEvenParameter SEAVeluPairLocalExpansion
open SEAVeluTargetCoeffFromXY WeierstrassCurve.Affine

theorem actual_velu_target_coefficients
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₄ = -(5 * actualQuotientCoefficients p d (by omega)
        a b point order 1) ∧
      W.a₆ = -(7 * actualQuotientCoefficients p d (by omega)
        a b point order 2) := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  obtain ⟨A, B, hAeq, hBeq, hA, hB, _, heq⟩ :=
    actual_velu_normalized_equation p d (by omega) a b point order
  obtain ⟨h1, h2, h3⟩ :=
    actual_velu_curve_is_short p d (by omega) a b point order
  have hshort : B ^ 2 = A ^ 3 +
      PowerSeries.C W.a₄ * (PowerSeries.X ^ 4 * A) +
        PowerSeries.C W.a₆ * PowerSeries.X ^ 6 := by
    simp only [h1, h2, h3, map_zero, zero_mul, sub_zero,
      add_zero, mul_one] at heq
    simpa only using heq
  have hxy := actual_velu_xy_four_six p d degree bound a b point
  dsimp only at hxy
  have hd4 : PowerSeries.coeff 4 B = -PowerSeries.coeff 4 A := by
    rw [hAeq, hBeq]
    exact hxy.1
  have hd6 : PowerSeries.coeff 6 B =
      -(2 * PowerSeries.coeff 6 A) := by
    rw [hAeq, hBeq]
    exact hxy.2
  obtain ⟨ht4, ht6⟩ :=
    target_coefficients_of_normalized_xy A B hA hB hd4 hd6
      W.a₄ W.a₆ hshort
  have hcell1 := actual_quotient_cell_eq_local
    p d (by omega) a b point order 1
  have hcell2 := actual_quotient_cell_eq_local
    p d (by omega) a b point order 2
  dsimp only at hcell1 hcell2
  have hA4 : PowerSeries.coeff 4 A =
      actualQuotientCoefficients p d (by omega) a b point order 1 := by
    rw [hAeq]
    simpa [even_substitution_coefficient] using hcell1.symm
  have hA6 : PowerSeries.coeff 6 A =
      actualQuotientCoefficients p d (by omega) a b point order 2 := by
    rw [hAeq]
    simpa [even_substitution_coefficient] using hcell2.symm
  constructor
  · simpa only [hA4] using ht4
  · simpa only [hA6] using ht6

theorem actual_velu_curve_coefficients
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let t : ZMod p := 6 * (roots.map (· ^ 2)).sum +
      2 * a * (d : ZMod p)
    let w : ZMod p := 10 * (roots.map (· ^ 3)).sum +
      6 * a * roots.sum + 4 * b * (d : ZMod p)
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    W.a₄ = a - 5 * t ∧ W.a₆ = b - 7 * w := by
  obtain ⟨h4, h6⟩ :=
    actual_velu_target_coefficients p d degree bound a b point order
  obtain ⟨ht, hw⟩ :=
    actual_target_candidates_from_quotient_x
      p d degree bound a b point order
  exact ⟨h4.trans ht.symm, h6.trans hw.symm⟩

/-- Vélu's *actual* quotient curve is the classical short curve obtained
from the complete odd cyclic kernel's root sums. -/
theorem actual_velu_curve_eq_root_sum_target
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    let roots := (Finset.univ.toList : List (Fin d)).map
      fun i => Point.xCoord (halfPoint point d i)
    let t : ZMod p := 6 * (roots.map (· ^ 2)).sum +
      2 * a * (d : ZMod p)
    let w : ZMod p := 10 * (roots.map (· ^ 3)).sum +
      6 * a * roots.sum + 4 * b * (d : ZMod p)
    letI := cyclicFintype point d order
    veluCurve (shortCurve a b) (AddSubgroup.zmultiples point) =
      shortCurve (a - 5 * t) (b - 7 * w) := by
  obtain ⟨h1, h2, h3⟩ :=
    actual_velu_curve_is_short p d (by omega) a b point order
  obtain ⟨h4, h6⟩ :=
    actual_velu_curve_coefficients p d degree bound a b point order
  exact WeierstrassCurve.ext
    (by simpa only [shortCurve] using h1)
    (by simpa only [shortCurve] using h2)
    (by simpa only [shortCurve] using h3)
    (by simpa only [shortCurve] using h4)
    (by simpa only [shortCurve] using h6)

end Cryptopals.SEAElkiesActualVeluTargetCurve

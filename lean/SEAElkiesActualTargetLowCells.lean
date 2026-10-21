import SEAElkiesActualVeluTargetCurve
import SEAElkiesOdeLow

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The target curve of the genuine odd cyclic quotient already fixes the
first two coefficients read by the Elkies host. Higher coefficients still
require the normalized differential/ODE comparison. -/
namespace Cryptopals.SEAElkiesActualTargetLowCells

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualVeluTargetCurve SEAElkiesOdeLow
open SEAElkiesActualQuotientCells SEAElkiesWpHostBridge
open WeierstrassCurve.Affine

theorem actual_target_first_two_cells
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 2 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : ((shortCurve a b)⁄(ZMod p)).toAffine.Point)
    (order : addOrderOf point = 2 * d + 1) :
    letI := cyclicFintype point d order
    let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
    actualSourceCoefficients W.a₄ W.a₆ (2 * d + 1) (by omega) 1 =
        actualQuotientCoefficients p d (by omega) a b point order 1 ∧
      actualSourceCoefficients W.a₄ W.a₆ (2 * d + 1) (by omega) 2 =
        actualQuotientCoefficients p d (by omega) a b point order 2 := by
  letI := cyclicFintype point d order
  let W := veluCurve (shortCurve a b) (AddSubgroup.zmultiples point)
  obtain ⟨h4, h6⟩ := actual_velu_target_coefficients
    p d degree bound a b point order
  have h5 : (5 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 5 := (ZMod.natCast_eq_zero_iff 5 p).mp hz
    have le : p ≤ 5 := Nat.le_of_dvd (by decide) dvd
    omega
  have h7 : (7 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 7 := (ZMod.natCast_eq_zero_iff 7 p).mp hz
    have le : p ≤ 7 := Nat.le_of_dvd (by decide) dvd
    omega
  constructor
  · rw [actual_source_c1 p d (by omega) bound W.a₄ W.a₆, h4]
    field_simp
  · rw [actual_source_c2 p d degree bound W.a₄ W.a₆, h6]
    field_simp

end Cryptopals.SEAElkiesActualTargetLowCells

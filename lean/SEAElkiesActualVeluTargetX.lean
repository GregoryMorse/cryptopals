import SEAElkiesActualVeluPowerSums
import SEAElkiesOdeLow

set_option autoImplicit false

/-! The source ODE converts the actual Vélu x-cells into the classical
target-candidate coefficients. The quotient y-equation is still needed to
identify these candidates with `veluCurve` itself. -/
namespace Cryptopals.SEAElkiesActualVeluTargetX

open QuadraticTwistCount SEAElkiesCyclicKernel
open SEAElkiesActualQuotientCells SEAElkiesActualVeluPowerSums
open SEAElkiesActualWpUnit SEAElkiesOdeLow
open WeierstrassCurve.Affine

theorem actual_target_candidates_from_quotient_x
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
    a - 5 * t = -(5 * actualQuotientCoefficients p d (by omega)
        a b point order 1) ∧
      b - 7 * w = -(7 * actualQuotientCoefficients p d (by omega)
        a b point order 2) := by
  dsimp only
  have hsecond := actual_quotient_second_power_sum
    p d (by omega) a b point order
  have hthird := actual_quotient_third_power_sum
    p d (by omega) a b point order
  dsimp only at hsecond hthird
  have hsource2 := actual_zmod_second_coefficient
    p d (by omega) bound a b
  have hsource3 := actual_zmod_third_coefficient
    p d degree bound a b
  constructor
  · rw [hsecond]
    linear_combination hsource2
  · rw [hthird]
    linear_combination hsource3

end Cryptopals.SEAElkiesActualVeluTargetX

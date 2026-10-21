import SchoofTorsionFibers

/-! The group-theoretic step shared by every odd division polynomial:
    equal x-coordinates of consecutive scalar multiples force their sum
    to vanish, unless the original point is the identity. -/

namespace Cryptopals.SchoofConsecutiveTorsion

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

theorem consecutive_same_x_implies_odd_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (n : ℕ) (point : (shortCurve a b).Point)
    (nonzero : point ≠ 0)
    (firstNonzero : n • point ≠ 0)
    (secondNonzero : (n + 1) • point ≠ 0)
    (same : xCoord a b (n • point) =
      xCoord a b ((n + 1) • point)) :
    (2 * n + 1) • point = 0 := by
  rcases xCoord_fiber_eq_or_neg a b (n • point)
      ((n + 1) • point) firstNonzero secondNonzero same with
    equal | opposite
  · have successor : (n + 1) • point = n • point + point := by
      rw [add_nsmul]
      simp
    rw [successor] at equal
    have canceled : n • point + 0 = n • point + point := by
      simpa using equal
    exact False.elim (nonzero (add_left_cancel canceled).symm)
  · have sumZero : n • point + (n + 1) • point = 0 := by
      rw [opposite]
      exact neg_add_cancel _
    have scalar : 2 * n + 1 = n + (n + 1) := by omega
    rw [scalar, add_nsmul]
    exact sumZero

end Cryptopals.SchoofConsecutiveTorsion

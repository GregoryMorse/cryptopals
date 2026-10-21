import SchoofPsi11Exceptional

/-! Group-theoretic endpoint of the eleventh-division 5P/6P test. -/
namespace Cryptopals.SchoofPsi11GroupLaw

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup

/-- Distinct fifth and sixth multiples with the same affine x-coordinate
    are negatives, so their sum is the eleventh multiple and vanishes. -/
theorem same_x_five_six_implies_eleven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (P : (Cryptopals.QuadraticTwistCount.shortCurve a b).Point)
    (nonzero : P ≠ 0)
    (u v w : K)
    (fifthPoint :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular u v)
    (sixthPoint :
      (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular u w)
    (fifth : 5 • P = WeierstrassCurve.Affine.Point.some u v fifthPoint)
    (sixth : 6 • P = WeierstrassCurve.Affine.Point.some u w sixthPoint) :
    11 • P = 0 := by
  by_cases equalY : v = w
  · subst w
    have equalPoints : 5 • P = 6 • P := by
      rw [fifth, sixth]
    have six : 6 • P = 5 • P + P := by
      rw [show (6 : ℕ) = 5 + 1 by decide, add_nsmul]
      simp
    rw [six] at equalPoints
    have canceled : (5 • P) + 0 = (5 • P) + P := by
      simpa using equalPoints
    exact False.elim (nonzero (add_left_cancel canceled).symm)
  · have opposite :
        WeierstrassCurve.Affine.Point.some u v fifthPoint +
          WeierstrassCurve.Affine.Point.some u w sixthPoint = 0 := by
      apply groupAffine_injective a b
      rw [group_add_opposite a b u v u w fifthPoint
        sixthPoint rfl equalY]
      rfl
    rw [show (11 : ℕ) = 5 + 6 by decide, add_nsmul,
      fifth, sixth]
    exact opposite

end Cryptopals.SchoofPsi11GroupLaw

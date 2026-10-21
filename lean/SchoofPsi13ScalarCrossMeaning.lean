import SchoofPsi13ScalarCrossFinal
import SchoofPsi13ScalarUnitMeaning
import SchoofPsi13JacobianMeaning

/-! The checked quotient identity says the actual sixth and seventh
    projective points have the same affine x-coordinate at every root. -/
namespace Cryptopals.SchoofPsi13ScalarCrossMeaning

open Cryptopals.SchoofPsi13JacobianSource
open Cryptopals.SchoofPsi13JacobianMeaning
open Cryptopals.SchoofPsi13ScalarData

private abbrev field : ℕ := 233970423115425145524320034830162017933

theorem sixth_seventh_same_x_at_root
    {K : Type*} [Field K]
    (hom : ZMod field →+* K) (x y : K)
    (root : Cryptopals.SchoofPsi13FastProof.polynomial.eval₂ hom x = 0)
    (curve : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13FastPair.cubic)).eval₂ hom x) :
    let p6 := denotePoint hom x y six
    let p7 := denotePoint hom x y seven
    p6.x / p6.z ^ 2 = p7.x / p7.z ^ 2 := by
  have z6 := Cryptopals.SchoofPsi13ScalarUnitMeaning.six_z_nonzero
    hom x y root curve
  have z7 := Cryptopals.SchoofPsi13ScalarUnitMeaning.seven_z_nonzero
    hom x y root
  have h := congrArg (denotePair hom x y)
    Cryptopals.SchoofPsi13ScalarCrossFinal.checked
  simp only [pair_mul_at_root hom x y root curve] at h
  have cross : (denotePoint hom x y six).x *
      (denotePoint hom x y seven).z ^ 2 =
      (denotePoint hom x y seven).x *
        (denotePoint hom x y six).z ^ 2 := by
    simpa only [denotePoint, pow_two] using h
  dsimp only
  exact (div_eq_div_iff (pow_ne_zero 2 z6) (pow_ne_zero 2 z7)).2 cross

end Cryptopals.SchoofPsi13ScalarCrossMeaning

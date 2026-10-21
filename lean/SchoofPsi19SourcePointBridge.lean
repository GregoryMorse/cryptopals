import SchoofPsi19JacobianMeaning
import SchoofPsi19FirstPointMeaning
import SchoofPsi19SecondPointMeaning

/-! The source coordinate model begins with the real torsion point and
    its actual first Frobenius image. -/
namespace Cryptopals.SchoofPsi19SourcePointBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem origin_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K) :
    Cryptopals.SchoofPsi19JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi19JacobianSource.origin = ⟨x, y, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    simp [Cryptopals.SchoofPsi19JacobianMeaning.denotePoint,
      Cryptopals.SchoofPsi19JacobianMeaning.denotePair,
      Cryptopals.SchoofPsi19JacobianSource.origin,
      Cryptopals.SchoofIntegerCertificate.integerPairAt,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem first_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi19JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi19JacobianSource.first =
        ⟨x ^ field, y ^ field, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact Cryptopals.SchoofPsi19FirstPointMeaning.first_x_at_classical_root
      hom x y root
  · exact Cryptopals.SchoofPsi19FirstPointMeaning.first_y_at_classical_root
      hom x y root curve
  · exact Cryptopals.SchoofPsi19FirstPointMeaning.first_z_is_one hom x y

theorem second_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi19JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi19JacobianSource.second =
        ⟨x ^ (field * field), y ^ (field * field), 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact Cryptopals.SchoofPsi19SecondPointMeaning.second_x_at_classical_root
      hom x y root
  · exact Cryptopals.SchoofPsi19SecondPointMeaning.second_y_at_classical_root
      hom x y root curve
  · exact Cryptopals.SchoofPsi19SecondPointMeaning.second_z_is_one hom x y

end Cryptopals.SchoofPsi19SourcePointBridge

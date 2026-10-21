import SchoofPsi13JacobianMeaning
import SchoofPsi13FirstPointMeaning
import SchoofPsi13SecondPointMeaning

/-! The source coordinate model begins with the real torsion point and
    its actual first Frobenius image. -/
namespace Cryptopals.SchoofPsi13SourcePointBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem origin_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K) :
    Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi13JacobianSource.origin = ⟨x, y, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    simp [Cryptopals.SchoofPsi13JacobianMeaning.denotePoint,
      Cryptopals.SchoofPsi13JacobianMeaning.denotePair,
      Cryptopals.SchoofPsi13JacobianSource.origin,
      Cryptopals.SchoofIntegerCertificate.integerPairAt,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem first_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi13JacobianSource.first =
        ⟨x ^ field, y ^ field, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact Cryptopals.SchoofPsi13FirstPointMeaning.first_x_at_classical_root
      hom x y root
  · exact Cryptopals.SchoofPsi13FirstPointMeaning.first_y_at_classical_root
      hom x y root curve
  · exact Cryptopals.SchoofPsi13FirstPointMeaning.first_z_is_one hom x y

theorem second_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi13JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi13JacobianSource.second =
        ⟨x ^ (field * field), y ^ (field * field), 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact Cryptopals.SchoofPsi13SecondPointMeaning.second_x_at_classical_root
      hom x y root
  · exact Cryptopals.SchoofPsi13SecondPointMeaning.second_y_at_classical_root
      hom x y root curve
  · exact Cryptopals.SchoofPsi13SecondPointMeaning.second_z_is_one hom x y

end Cryptopals.SchoofPsi13SourcePointBridge

import SchoofPsi11JacobianMeaning
import SchoofPsi11FirstPointMeaning
import SchoofPsi11SourceFirstDouble
import SchoofPsi11ScanUnitMeaning
import SchoofPsi11SecondPointMeaning

/-! The source coordinate model begins with the real torsion point and
    its actual first Frobenius image. -/
namespace Cryptopals.SchoofPsi11SourcePointBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem origin_at_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K) :
    Cryptopals.SchoofPsi11JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi11JacobianSource.origin = ⟨x, y, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext <;>
    simp [Cryptopals.SchoofPsi11JacobianMeaning.denotePoint,
      Cryptopals.SchoofPsi11JacobianMeaning.denotePair,
      Cryptopals.SchoofPsi11JacobianSource.origin,
      Cryptopals.SchoofIntegerCertificate.integerPairAt,
      Cryptopals.SchoofIntBridge.castCoefficients,
      Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
      Cryptopals.SchoofTorsionRing.fromCoefficients_empty]

theorem first_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi11JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi11JacobianSource.first =
        ⟨x ^ field, y ^ field, 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact Cryptopals.SchoofPsi11FirstPointMeaning.first_x_at_classical_root
      hom x y root
  · exact Cryptopals.SchoofPsi11FirstPointMeaning.first_y_at_classical_root
      hom x y root curve
  · exact Cryptopals.SchoofPsi11FirstPointMeaning.first_z_is_one hom x y

theorem first_double_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi11JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi11JacobianSource.firstDoubled =
    Cryptopals.SchoofProjective.double
      (hom (-95051 : ZMod field)) ⟨x ^ field, y ^ field, 1⟩ := by
  have fastRoot := Cryptopals.SchoofPsi11RootBridge.fast_root_of_classical
    hom x root
  have curvePolynomial : y * y =
      (Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi11FastPair.cubic)).eval₂ hom x := by
    change y * y = Cryptopals.SchoofPsi11PowerCompute.denote hom x
      [11279326, -95051, 0, 1]
    rw [Cryptopals.SchoofPsi11PowerBridge.cubic_denotation]
    exact curve
  have doubling :=
    Cryptopals.SchoofPsi11JacobianMeaning.source_double_at_root
      hom x y fastRoot curvePolynomial
      Cryptopals.SchoofPsi11JacobianSource.curveA
      Cryptopals.SchoofPsi11JacobianSource.first
  rw [Cryptopals.SchoofPsi11SourceFirstDouble.first_double_matches_data]
    at doubling
  change Cryptopals.SchoofPsi11JacobianMeaning.denotePoint hom x y
    Cryptopals.SchoofPsi11JacobianSource.firstDoubled = _ at doubling
  rw [Cryptopals.SchoofPsi11SourcePointBridge.first_at_classical_root
    hom x y root curve] at doubling
  have a := Cryptopals.SchoofPsi11JacobianMeaning.scalar_at_root
    hom x y (-95051)
  change Cryptopals.SchoofPsi11JacobianMeaning.denotePair hom x y
    Cryptopals.SchoofPsi11JacobianSource.curveA =
      hom (-95051 : ZMod field) at a
  rw [a] at doubling
  exact doubling

theorem second_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x y : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0)
    (curve : y * y =
      x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) :
    Cryptopals.SchoofPsi11JacobianMeaning.denotePoint hom x y
      Cryptopals.SchoofPsi11JacobianSource.second =
        ⟨x ^ (field * field), y ^ (field * field), 1⟩ := by
  apply Cryptopals.SchoofProjective.Point.ext
  · exact Cryptopals.SchoofPsi11SecondPointMeaning.second_x_at_classical_root
      hom x y root
  · exact Cryptopals.SchoofPsi11SecondPointMeaning.second_y_at_classical_root
      hom x y root curve
  · exact Cryptopals.SchoofPsi11SecondPointMeaning.second_z_is_one hom x y

end Cryptopals.SchoofPsi11SourcePointBridge

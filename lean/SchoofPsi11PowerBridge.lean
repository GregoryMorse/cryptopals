import SchoofPsi11XLadder
import SchoofPsi11YRatioLadder
import SchoofPsi11RootBridge

/-! Interpret the checked eleventh-division quotient powers as genuine
    Frobenius coordinates at every classical Ψ₁₁ root. -/
namespace Cryptopals.SchoofPsi11PowerBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem cubic_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      [11279326, -95051, 0, 1] =
        x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field) := by
  simp [Cryptopals.SchoofPsi11PowerCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    map_ofNat]
  ring

theorem x_frobenius_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11XStage177.value1 = x ^ field := by
  have fastRoot := Cryptopals.SchoofPsi11RootBridge.fast_root_of_classical
    hom x root
  exact Cryptopals.SchoofPsi11XLadder.x_ladder
    (Cryptopals.SchoofPsi11PowerCompute.denote hom x) x
    (fun left right =>
      Cryptopals.SchoofPsi11FastProof.mulMod_at_root
        hom x left right fastRoot)
    (Cryptopals.SchoofPsi11PowerCompute.denote_x hom x)

theorem yratio_frobenius_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11YRatioStage175.value1 =
        (x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field)) ^ ((field - 1) / 2) := by
  have fastRoot := Cryptopals.SchoofPsi11RootBridge.fast_root_of_classical
    hom x root
  exact Cryptopals.SchoofPsi11YRatioLadder.yratio_ladder
    (Cryptopals.SchoofPsi11PowerCompute.denote hom x)
    (x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (fun left right =>
      Cryptopals.SchoofPsi11FastProof.mulMod_at_root
        hom x left right fastRoot)
    (cubic_denotation hom x)

end Cryptopals.SchoofPsi11PowerBridge

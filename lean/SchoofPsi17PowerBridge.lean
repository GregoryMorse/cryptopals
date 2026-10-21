import SchoofPsi17XLadder
import SchoofPsi17YRatioLadder
import SchoofPsi17RootBridge

/-! The checked Psi-17 quotient powers are actual Frobenius coordinates
    at every classical division root. -/
namespace Cryptopals.SchoofPsi17PowerBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem cubic_denotation
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K) :
    Cryptopals.SchoofPsi17PowerCompute.denote hom x
      [11279326, -95051, 0, 1] =
        x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field) := by
  simp [Cryptopals.SchoofPsi17PowerCompute.denote,
    Cryptopals.SchoofIntBridge.castCoefficients,
    Cryptopals.SchoofTorsionRing.fromCoefficients_cons,
    Cryptopals.SchoofTorsionRing.fromCoefficients_empty,
    map_ofNat]
  ring

theorem x_frobenius_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (17 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi17PowerCompute.denote hom x
      Cryptopals.SchoofPsi17XStage177.value1 = x ^ field := by
  have fastRoot := Cryptopals.SchoofPsi17RootBridge.fast_root_of_classical
    hom x root
  exact Cryptopals.SchoofPsi17XLadder.x_ladder
    (Cryptopals.SchoofPsi17PowerCompute.denote hom x) x
    (fun left right =>
      Cryptopals.SchoofPsi17FastProof.mulMod_at_root
        hom x left right fastRoot)
    (Cryptopals.SchoofPsi17PowerCompute.denote_x hom x)

theorem yratio_frobenius_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (17 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi17PowerCompute.denote hom x
      Cryptopals.SchoofPsi17YRatioStage175.value1 =
        (x ^ 3 + hom (-95051 : ZMod field) * x +
          hom (11279326 : ZMod field)) ^ ((field - 1) / 2) := by
  have fastRoot := Cryptopals.SchoofPsi17RootBridge.fast_root_of_classical
    hom x root
  exact Cryptopals.SchoofPsi17YRatioLadder.yratio_ladder
    (Cryptopals.SchoofPsi17PowerCompute.denote hom x)
    (x ^ 3 + hom (-95051 : ZMod field) * x +
      hom (11279326 : ZMod field))
    (fun left right =>
      Cryptopals.SchoofPsi17FastProof.mulMod_at_root
        hom x left right fastRoot)
    (cubic_denotation hom x)

end Cryptopals.SchoofPsi17PowerBridge

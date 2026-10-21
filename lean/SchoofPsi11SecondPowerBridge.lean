import SchoofPsi11XSquareLadder
import SchoofPsi11YConjugateLadder
import SchoofPsi11PowerBridge
import SchoofPsi11ScanBaseCross

/-! The second Frobenius coordinates come from one more source-shaped
    binary-power ladder, rather than from unverified Python arrays. -/
namespace Cryptopals.SchoofPsi11SecondPowerBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem second_x_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanData.secondXPower = x ^ (field * field) := by
  have fastRoot := Cryptopals.SchoofPsi11RootBridge.fast_root_of_classical
    hom x root
  have baseMeaning :
      Cryptopals.SchoofPsi11PowerCompute.denote hom x
        Cryptopals.SchoofPsi11ScanData.firstXPower = x ^ field := by
    rw [Cryptopals.SchoofPsi11ScanBaseCross.first_x_matches_checked_ladder]
    exact Cryptopals.SchoofPsi11PowerBridge.x_frobenius_at_classical_root
      hom x root
  have ladder := Cryptopals.SchoofPsi11XSquareLadder.xsquare_ladder
    (Cryptopals.SchoofPsi11PowerCompute.denote hom x) (x ^ field)
    (fun left right =>
      Cryptopals.SchoofPsi11FastProof.mulMod_at_root
        hom x left right fastRoot)
    (by simpa only [Cryptopals.SchoofPsi11ScanData.firstXPower] using
      baseMeaning)
  rw [← Cryptopals.SchoofPsi11ScanBaseCross.second_x_matches_checked_ladder]
    at ladder
  simpa only [pow_mul] using ladder

theorem second_y_multiplier_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (11 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanData.secondYMultiplier =
      (x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2) *
      ((x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2)) ^ field := by
  have fastRoot := Cryptopals.SchoofPsi11RootBridge.fast_root_of_classical
    hom x root
  let cubic := x ^ 3 + hom (-95051 : ZMod field) * x +
    hom (11279326 : ZMod field)
  have first : Cryptopals.SchoofPsi11PowerCompute.denote hom x
      Cryptopals.SchoofPsi11ScanData.firstYMultiplier =
        cubic ^ ((field - 1) / 2) := by
    rw [Cryptopals.SchoofPsi11ScanBaseCross.first_y_matches_checked_ladder]
    exact Cryptopals.SchoofPsi11PowerBridge.yratio_frobenius_at_classical_root
      hom x root
  have ladder := Cryptopals.SchoofPsi11YConjugateLadder.yconjugate_ladder
    (Cryptopals.SchoofPsi11PowerCompute.denote hom x)
    (cubic ^ ((field - 1) / 2))
    (fun left right =>
      Cryptopals.SchoofPsi11FastProof.mulMod_at_root
        hom x left right fastRoot)
    (by simpa only [Cryptopals.SchoofPsi11ScanData.firstYMultiplier] using first)
  have product := Cryptopals.SchoofPsi11FastProof.mulMod_at_root
    hom x Cryptopals.SchoofPsi11YRatioStage175.value1
    Cryptopals.SchoofPsi11YConjugateStage177.value1 fastRoot
  rw [← Cryptopals.SchoofPsi11ScanBaseCross.second_y_matches_checked_ladders]
    at product
  rw [Cryptopals.SchoofPsi11PowerBridge.yratio_frobenius_at_classical_root
    hom x root, ladder] at product
  exact product

end Cryptopals.SchoofPsi11SecondPowerBridge

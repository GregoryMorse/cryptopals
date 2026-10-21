import SchoofPsi19XSquareLadder
import SchoofPsi19YConjugateLadder
import SchoofPsi19PowerBridge

/-! Interpret the second Frobenius ladders at classical Psi-19 roots. -/
namespace Cryptopals.SchoofPsi19SecondPowerBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem second_x_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi19PowerCompute.denote hom x
      Cryptopals.SchoofPsi19XSquareStage177.value1 =
        x ^ (field * field) := by
  have fastRoot := Cryptopals.SchoofPsi19RootBridge.fast_root_of_classical
    hom x root
  have first :=
    Cryptopals.SchoofPsi19PowerBridge.x_frobenius_at_classical_root
      hom x root
  have ladder := Cryptopals.SchoofPsi19XSquareLadder.xsquare_ladder
    (Cryptopals.SchoofPsi19PowerCompute.denote hom x) (x ^ field)
    (fun left right =>
      Cryptopals.SchoofPsi19FastProof.mulMod_at_root
        hom x left right fastRoot)
    (by simpa only [Cryptopals.SchoofPsi19XStage177.value1] using first)
  simpa only [pow_mul] using ladder

theorem second_y_multiplier_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi19PowerCompute.denote hom x
      (Cryptopals.SchoofPsi19FastProof.mulMod
        Cryptopals.SchoofPsi19YRatioStage175.value1
        Cryptopals.SchoofPsi19YConjugateStage177.value1) =
      (x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2) *
      ((x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2)) ^ field := by
  have fastRoot := Cryptopals.SchoofPsi19RootBridge.fast_root_of_classical
    hom x root
  let cubic := x ^ 3 + hom (-95051 : ZMod field) * x +
    hom (11279326 : ZMod field)
  have first : Cryptopals.SchoofPsi19PowerCompute.denote hom x
      Cryptopals.SchoofPsi19YRatioStage175.value1 =
        cubic ^ ((field - 1) / 2) :=
    Cryptopals.SchoofPsi19PowerBridge.yratio_frobenius_at_classical_root
      hom x root
  have conjugate := Cryptopals.SchoofPsi19YConjugateLadder.yconjugate_ladder
    (Cryptopals.SchoofPsi19PowerCompute.denote hom x)
    (cubic ^ ((field - 1) / 2))
    (fun left right =>
      Cryptopals.SchoofPsi19FastProof.mulMod_at_root
        hom x left right fastRoot)
    (by simpa only [Cryptopals.SchoofPsi19YRatioStage175.value1] using first)
  rw [Cryptopals.SchoofPsi19FastProof.mulMod_at_root
    hom x Cryptopals.SchoofPsi19YRatioStage175.value1
    Cryptopals.SchoofPsi19YConjugateStage177.value1 fastRoot,
    first, conjugate]

end Cryptopals.SchoofPsi19SecondPowerBridge

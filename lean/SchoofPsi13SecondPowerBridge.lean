import SchoofPsi13XSquareLadder
import SchoofPsi13YConjugateLadder
import SchoofPsi13PowerBridge

/-! Interpret the second Frobenius power ladders at each classical Ψ₁₃ root. -/
namespace Cryptopals.SchoofPsi13SecondPowerBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem second_x_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi13PowerCompute.denote hom x
      Cryptopals.SchoofPsi13XSquareStage177.value1 =
        x ^ (field * field) := by
  have fastRoot := Cryptopals.SchoofPsi13RootBridge.fast_root_of_classical
    hom x root
  have first :=
    Cryptopals.SchoofPsi13PowerBridge.x_frobenius_at_classical_root
      hom x root
  have ladder := Cryptopals.SchoofPsi13XSquareLadder.xsquare_ladder
    (Cryptopals.SchoofPsi13PowerCompute.denote hom x) (x ^ field)
    (fun left right =>
      Cryptopals.SchoofPsi13FastProof.mulMod_at_root
        hom x left right fastRoot)
    (by simpa only [Cryptopals.SchoofPsi13XStage177.value1] using first)
  simpa only [pow_mul] using ladder

theorem second_y_multiplier_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi13PowerCompute.denote hom x
      (Cryptopals.SchoofPsi13FastProof.mulMod
        Cryptopals.SchoofPsi13YRatioStage175.value1
        Cryptopals.SchoofPsi13YConjugateStage177.value1) =
      (x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2) *
      ((x ^ 3 + hom (-95051 : ZMod field) * x +
        hom (11279326 : ZMod field)) ^ ((field - 1) / 2)) ^ field := by
  have fastRoot := Cryptopals.SchoofPsi13RootBridge.fast_root_of_classical
    hom x root
  let cubic := x ^ 3 + hom (-95051 : ZMod field) * x +
    hom (11279326 : ZMod field)
  have first : Cryptopals.SchoofPsi13PowerCompute.denote hom x
      Cryptopals.SchoofPsi13YRatioStage175.value1 =
        cubic ^ ((field - 1) / 2) :=
    Cryptopals.SchoofPsi13PowerBridge.yratio_frobenius_at_classical_root
      hom x root
  have conjugate := Cryptopals.SchoofPsi13YConjugateLadder.yconjugate_ladder
    (Cryptopals.SchoofPsi13PowerCompute.denote hom x)
    (cubic ^ ((field - 1) / 2))
    (fun left right =>
      Cryptopals.SchoofPsi13FastProof.mulMod_at_root
        hom x left right fastRoot)
    (by simpa only [Cryptopals.SchoofPsi13YRatioStage175.value1] using first)
  rw [Cryptopals.SchoofPsi13FastProof.mulMod_at_root
    hom x Cryptopals.SchoofPsi13YRatioStage175.value1
    Cryptopals.SchoofPsi13YConjugateStage177.value1 fastRoot,
    first, conjugate]

end Cryptopals.SchoofPsi13SecondPowerBridge

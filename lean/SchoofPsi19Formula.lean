import SchoofTorsionRing

/-! The universal odd division-polynomial recurrence specialized at 19. -/
namespace Cryptopals.SchoofPsi19Formula

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem classical_nineteen_recurrence :
    W.preΨ (19 : ℤ) =
      W.preΨ (11 : ℤ) * W.preΨ (9 : ℤ) ^ 3 -
        W.preΨ (8 : ℤ) * W.preΨ (10 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
  have classical := Cryptopals.SchoofTorsionRing.shortCurve_prePsi_odd_host
    (-95051 : ZMod field) (11279326 : ZMod field) 9
  simpa only [W, Int.reduceAdd, Int.reduceMul, Int.reduceSub,
    show ¬Even (9 : ℤ) by decide, ↓reduceIte,
    _root_.one_mul, _root_.mul_one,
    Cryptopals.SchoofTorsionRing.shortCurve_psi2Squared] using classical

end Cryptopals.SchoofPsi19Formula

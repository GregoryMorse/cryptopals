import SchoofPsi17NineSquareMeaning

/-! A small ring argument converts the reduced certificate into the
    classical ninth-point numerator. -/
namespace Cryptopals.SchoofPsi17NineClassicalAlgebra

open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem classical_from_reduced
    (t : Polynomial (ZMod field))
    (reduced :
      t * t +
          W.preΨ (10 : ℤ) * W.preΨ (8 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 +
          W.preΨ (7 : ℤ) * W.preΨ (9 : ℤ) ^ 3 =
        3 * X * W.ΨSq (8 : ℤ) * W.preΨ (9 : ℤ) ^ 2) :
    t * t +
        W.preΨ (7 : ℤ) * W.preΨ (9 : ℤ) ^ 3 -
        2 * X * W.ΨSq (8 : ℤ) * W.preΨ (9 : ℤ) ^ 2 =
      W.Φ (9 : ℤ) * W.ΨSq (8 : ℤ) := by
  have sq8 : W.ΨSq (8 : ℤ) =
      W.preΨ (8 : ℤ) ^ 2 * W.Ψ₂Sq := by
    simp only [WeierstrassCurve.ΨSq,
      show Even (8 : ℤ) by decide, ↓reduceIte]
  rw [sq8] at reduced ⊢
  rw [Cryptopals.SchoofPsi17NineSquareMeaning.phi9_explicit]
  linear_combination reduced

end Cryptopals.SchoofPsi17NineClassicalAlgebra

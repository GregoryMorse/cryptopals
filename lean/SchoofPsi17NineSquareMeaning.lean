import SchoofPsi17EightXFinal

/-! Interpret the checked eighth-point squared denominator. -/
namespace Cryptopals.SchoofPsi17NineSquareMeaning

open Cryptopals.SchoofPsi17EightXData (psi8Sq psi8SqPsi2)
open Cryptopals.SchoofPsi13ClassicalData (psi8)
open Cryptopals.SchoofPsi7PublishedRecurrenceData (psi2)
open Cryptopals.SchoofPsi7PublishedBase (denote denote_mul)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem psi8_sq_psi2_represents :
    denote psi8SqPsi2 = W.ΨSq (8 : ℤ) := by
  have h12 : denote psi8SqPsi2 = denote psi8Sq * denote psi2 := by
    rw [← Cryptopals.SchoofPsi17EightXStep12.checked, denote_mul]
  have h11 : denote psi8Sq = denote psi8 * denote psi8 := by
    rw [← Cryptopals.SchoofPsi17EightXStep11.checked, denote_mul]
  rw [h12, h11,
    Cryptopals.SchoofPsi13ClassicalFinal.published_psi8_represents_classical,
    Cryptopals.SchoofPsi7PublishedBase.psi2_represents]
  simp only [WeierstrassCurve.ΨSq,
    show Even (8 : ℤ) by decide, ↓reduceIte]
  ring

theorem phi9_explicit :
    W.Φ (9 : ℤ) =
      X * W.preΨ (9 : ℤ) ^ 2 -
        W.preΨ (10 : ℤ) * W.preΨ (8 : ℤ) * W.Ψ₂Sq := by
  simp only [WeierstrassCurve.Φ, WeierstrassCurve.ΨSq,
    Int.reduceAdd, Int.reduceSub,
    show ¬ Even (9 : ℤ) by decide, ↓reduceIte,
    _root_.mul_one]

end Cryptopals.SchoofPsi17NineSquareMeaning

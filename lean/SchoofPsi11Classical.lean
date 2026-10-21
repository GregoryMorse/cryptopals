import SchoofPsi11SixData
import SchoofPsi11Published

/-! Identify the published curve's generated lower recurrence with the
    classical sixth division polynomial, preparing the eleventh step. -/
namespace Cryptopals.SchoofPsi11Classical

set_option maxHeartbeats 1000000

open Cryptopals.SchoofPsi11SixData
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7PublishedRecurrenceData
open Cryptopals.SchoofPsi7Published
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933
private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem inner_represents :
    denote inner = W.preΨ (5 : ℤ) - W.preΨ₄ ^ 2 := by
  have h := Cryptopals.SchoofIntBridge.sourceIntegerDifference_correct
    field psi5 psi4Square
  change denote (Cryptopals.SchoofIntBridge.sourceIntegerDifference
    field psi5 psi4Square) = denote psi5 - denote psi4Square at h
  rw [inner_recurrence, psi5_represents, psi4_square_represents] at h
  exact h

theorem published_psi6_represents_classical :
    denote coefficients = W.preΨ (6 : ℤ) := by
  have h := congrArg denote six_recurrence
  rw [denote_mul, psi3_represents, inner_represents] at h
  have classical := shortCurve_prePsi_even_host
    (-95051 : ZMod field) (11279326 : ZMod field) 3
  have formula : W.preΨ (6 : ℤ) =
      W.Ψ₃ * (W.preΨ (5 : ℤ) - W.preΨ₄ ^ 2) := by
    simpa only [W, WeierstrassCurve.preΨ_one,
      WeierstrassCurve.preΨ_two,
      WeierstrassCurve.preΨ_three,
      WeierstrassCurve.preΨ_four,
      one_pow, _root_.one_mul, _root_.mul_one, Int.reduceAdd,
      Int.reduceSub, Int.reduceMul] using classical
  exact h.symm.trans formula.symm

end Cryptopals.SchoofPsi11Classical

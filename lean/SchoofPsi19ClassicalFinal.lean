import SchoofPsi19ClassicalStep5
import SchoofPsi19Formula

/-! The checked degree-180 coefficient list is the classical nineteenth
division polynomial of the published curve. -/
namespace Cryptopals.SchoofPsi19ClassicalFinal

set_option maxHeartbeats 1000000

open Cryptopals.SchoofPsi19ClassicalData
open Cryptopals.SchoofPsi7PublishedBase
open Cryptopals.SchoofPsi7Published
open Cryptopals.SchoofPsi11ClassicalFinal
open Cryptopals.SchoofPsi13ClassicalFinal
open Cryptopals.SchoofPsi17ClassicalFinal
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem ten_square_represents :
    denote tenSquare = W.preΨ (10 : ℤ) ^ 2 := by
  rw [Cryptopals.SchoofPsi19ClassicalStep0.checked]
  simp only [psi10]
  rw [psi10_represents]
  ring

theorem ten_cube_represents :
    denote tenCube = W.preΨ (10 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi19ClassicalStep1.checked,
    ten_square_represents]
  simp only [psi10]
  rw [psi10_represents]
  ring

theorem left_represents :
    denote left = W.preΨ (11 : ℤ) * W.preΨ (9 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi19ClassicalStep2.checked]
  simp only [psi11, nineCube]
  rw [published_psi11_represents_classical, nine_cube_represents]

theorem right_core_represents :
    denote rightCore = W.preΨ (8 : ℤ) * W.preΨ (10 : ℤ) ^ 3 := by
  rw [Cryptopals.SchoofPsi19ClassicalStep3.checked]
  simp only [psi8]
  rw [published_psi8_represents_classical, ten_cube_represents]

theorem right_represents :
    denote right = W.preΨ (8 : ℤ) * W.preΨ (10 : ℤ) ^ 3 * W.Ψ₂Sq ^ 2 := by
  rw [Cryptopals.SchoofPsi19ClassicalStep4.checked,
    right_core_represents]
  simp only [psi2Square]
  rw [psi2_square_represents]

theorem published_psi19_represents_classical :
    denote psi19 = W.preΨ (19 : ℤ) := by
  rw [Cryptopals.SchoofPsi19ClassicalStep5.checked,
    left_represents, right_represents]
  exact Cryptopals.SchoofPsi19Formula.classical_nineteen_recurrence.symm

end Cryptopals.SchoofPsi19ClassicalFinal

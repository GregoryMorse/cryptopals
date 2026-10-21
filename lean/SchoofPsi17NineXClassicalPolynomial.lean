import SchoofPsi17NineBalanceFinal
import SchoofPsi17NineClassicalAlgebra

/-! The exact checked ninth-point X numerator, as a polynomial identity. -/
namespace Cryptopals.SchoofPsi17NineXClassicalPolynomial

open Cryptopals.SchoofPsi17NineRData (quotient)
open Cryptopals.SchoofPsi7PublishedBase (denote)
open Cryptopals.SchoofTorsionRing
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  shortCurve (-95051 : ZMod field) (11279326 : ZMod field)

theorem ninth_x_classical_polynomial :
    denote quotient * denote quotient +
        W.preΨ (7 : ℤ) * W.preΨ (9 : ℤ) ^ 3 -
        2 * X * W.ΨSq (8 : ℤ) * W.preΨ (9 : ℤ) ^ 2 =
      W.Φ (9 : ℤ) * W.ΨSq (8 : ℤ) := by
  have reduced :=
    Cryptopals.SchoofPsi17NineBalanceFinal.ninth_x_reduced_polynomial
  rw [Cryptopals.SchoofPsi17ClassicalFinal.seventeen_left_represents,
    Cryptopals.SchoofPsi17ClassicalFinal.seventeen_right_represents,
    Cryptopals.SchoofPsi17NineSquareMeaning.psi8_sq_psi2_represents,
    Cryptopals.SchoofPsi17ClassicalFinal.nine_square_represents] at reduced
  exact Cryptopals.SchoofPsi17NineClassicalAlgebra.classical_from_reduced
    (denote quotient) reduced

end Cryptopals.SchoofPsi17NineXClassicalPolynomial

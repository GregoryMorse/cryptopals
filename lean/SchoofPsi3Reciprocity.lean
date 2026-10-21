import Mathlib.NumberTheory.LegendreSymbol.QuadraticReciprocity
import Mathlib.Tactic

/-! The explicit supplementary quadratic-reciprocity law needed after the
    three-division discriminant is reduced to minus three times a square. -/
namespace Cryptopals.SchoofPsi3Reciprocity

open ZMod

theorem neg_three_legendre_reciprocity
    (p : Nat) [Fact p.Prime] (large : 3 < p) :
    legendreSym p (-3) = legendreSym 3 (p : Int) := by
  have hp2 : p ≠ 2 := by omega
  have odd : p % 2 = 1 :=
    (Nat.Prime.mod_two_eq_one_iff_ne_two Fact.out).mpr hp2
  have qr := @legendreSym.quadratic_reciprocity' p 3 _ _ hp2
    (by decide : (3 : Nat) ≠ 2)
  have sign : χ₄ p = (-1 : Int) ^ (p / 2) := χ₄_eq_neg_one_pow odd
  calc
    legendreSym p (-3) = χ₄ p * legendreSym p 3 :=
      legendreSym.at_neg hp2 3
    _ = (-1 : Int) ^ (p / 2) * legendreSym p 3 := by rw [sign]
    _ = legendreSym 3 (p : Int) := by
      simpa using qr.symm

theorem legendre_three_of_mod_one
    (p : Nat) (remainder : p % 3 = 1) :
    legendreSym 3 (p : Int) = 1 := by
  have cast : (p : ZMod 3) = 1 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_one_eq_one_mod, remainder]
  apply (legendreSym.eq_one_iff (p := 3)
    (a := (p : Int)) (by simp [cast])).mpr
  simp [cast]

theorem legendre_three_of_mod_two
    (p : Nat) (remainder : p % 3 = 2) :
    legendreSym 3 (p : Int) = -1 := by
  have cast : (p : ZMod 3) = 2 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_two_eq_two_mod, remainder]
  apply (legendreSym.eq_neg_one_iff (p := 3) (a := (p : Int))).mpr
  simpa [cast] using (show ¬ IsSquare (2 : ZMod 3) by decide)

/-- The discriminant square class is the residue of the characteristic
    modulo three. This is the explicit reciprocity step in the alternative
    level-three proof of Frobenius determinant. -/
theorem neg_three_square_iff_mod_three_one
    (p : Nat) [Fact p.Prime] (large : 3 < p) :
    IsSquare (-3 : ZMod p) ↔ p % 3 = 1 := by
  have hp3 : p ≠ 3 := by omega
  have cast : (((-3 : Int) : ZMod p)) = (-3 : ZMod p) := by norm_num
  have nonzero : (-3 : ZMod p) ≠ 0 :=
    neg_ne_zero.mpr (prime_ne_zero p 3 hp3)
  have nonzeroInt : (((-3 : Int) : ZMod p)) ≠ 0 := by
    simpa only [cast] using nonzero
  have notZero : p % 3 ≠ 0 := by
    intro zero
    have divides : 3 ∣ p := Nat.dvd_of_mod_eq_zero zero
    have equal : 3 = p :=
      (Nat.prime_dvd_prime_iff_eq (by decide : Nat.Prime 3) Fact.out).mp divides
    omega
  have cases : p % 3 = 1 ∨ p % 3 = 2 := by
    have bound : p % 3 < 3 := Nat.mod_lt p (by decide)
    omega
  have reciprocity := neg_three_legendre_reciprocity p large
  constructor
  · intro square
    rcases cases with one | two
    · exact one
    · have symbol : legendreSym p (-3) = 1 :=
        (legendreSym.eq_one_iff (p := p) (a := -3) nonzeroInt).mpr
          (by simpa only [cast] using square)
      rw [reciprocity, legendre_three_of_mod_two p two] at symbol
      omega
  · intro one
    have symbol : legendreSym p (-3) = 1 := by
      rw [reciprocity, legendre_three_of_mod_one p one]
    have square :=
      (legendreSym.eq_one_iff (p := p) (a := -3) nonzeroInt).mp symbol
    simpa only [cast] using square

end Cryptopals.SchoofPsi3Reciprocity

import PrimeRootManualCriterion66
import TonelliNonresidueSearch66

set_option autoImplicit false

namespace Cryptopals.OddPrimeManualLegendre66

open Cryptopals.PrimeRootManualCriterion66 Cryptopals.ModularArithmetic
open Cryptopals.TonelliNonresidueSearch66

/-- For every odd prime, the handwritten Euler power has exactly the three
    host-visible outcomes: zero, one for a nonzero square, and `p-1` for a
    nonsquare. This includes the Tonelli-Shanks branch `p = 1 (mod 4)`. -/
theorem manual_legendre_classes (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p) :
    (value = 0 ∧ powMod value.val ((p - 1) / 2) p = 0) ∨
    ((∃ root : ZMod p, root * root = value) ∧ value ≠ 0 ∧
      powMod value.val ((p - 1) / 2) p = 1) ∨
    ((¬∃ root : ZMod p, root * root = value) ∧
      powMod value.val ((p - 1) / 2) p = p - 1) := by
  have pPositive : 0 < p := (Fact.out : p.Prime).pos
  have primeBound : 2 ≤ p := (Fact.out : p.Prime).two_le
  have pAtLeastThree : 3 ≤ p := by omega
  have parity : p % 2 = 1 :=
    (Fact.out : p.Prime).eq_two_or_odd.resolve_left oddPrime
  have half : p / 2 = (p - 1) / 2 := by omega
  let symbol := powMod value.val ((p - 1) / 2) p
  have bound : symbol < p := powMod_bound value.val ((p - 1) / 2) p pPositive
  have cast : (symbol : ZMod p) = value ^ ((p - 1) / 2) :=
    pow_mod_cast p value ((p - 1) / 2)
  have symbolVal : (symbol : ZMod p).val = symbol :=
    ZMod.val_natCast_of_lt bound
  have oneVal : (1 : ZMod p).val = 1 := by
    exact (ZMod.val_one_eq_one_mod p).trans (Nat.mod_eq_of_lt (by omega))
  have symbolOne (one : value ^ ((p - 1) / 2) = 1) : symbol = 1 := by
    have castOne : (symbol : ZMod p) = 1 := cast.trans one
    have values := congrArg ZMod.val castOne
    simpa only [symbolVal, oneVal] using values
  by_cases zero : value = 0
  · have exponentPositive : 0 < (p - 1) / 2 := by omega
    have castZero : (symbol : ZMod p) = 0 := by
      rw [cast, zero]
      exact zero_pow (Nat.ne_of_gt exponentPositive)
    have values := congrArg ZMod.val castZero
    left
    exact ⟨zero, by simpa only [symbolVal, ZMod.val_zero] using values⟩
  · have choices := ZMod.pow_div_two_eq_neg_one_or_one p zero
    rw [half] at choices
    have euler := ZMod.euler_criterion p zero
    rw [half] at euler
    rcases choices with one | negative
    · obtain ⟨root, rootSquare⟩ := euler.mpr one
      exact Or.inr (Or.inl ⟨⟨root, rootSquare.symm⟩, zero, symbolOne one⟩)
    · have negVal : (-1 : ZMod p).val = p - 1 := by
        cases p with
        | zero => omega
        | succ n => simp
      have castNegative : (symbol : ZMod p) = -1 := cast.trans negative
      have values := congrArg ZMod.val castNegative
      have symbolNegative : symbol = p - 1 := by
        simpa only [symbolVal, negVal] using values
      have nonsquare : ¬∃ root : ZMod p, root * root = value := by
        rintro ⟨root, rootSquare⟩
        have one : value ^ ((p - 1) / 2) = 1 :=
          euler.mp ⟨root, rootSquare.symm⟩
        have symbolOne := symbolOne one
        omega
      exact Or.inr (Or.inr ⟨nonsquare, symbolNegative⟩)

theorem symbol_of_nonsquare (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p)
    (nonsquare : ¬∃ root : ZMod p, root * root = value) :
    powMod value.val ((p - 1) / 2) p = p - 1 := by
  rcases manual_legendre_classes p oddPrime value with
    ⟨zero, _⟩ | ⟨square, _, _⟩ | ⟨_, result⟩
  · exact False.elim (nonsquare ⟨0, by simp [zero]⟩)
  · exact False.elim (nonsquare square)
  · exact result

theorem symbol_of_nonzero_square (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p) (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value) :
    powMod value.val ((p - 1) / 2) p = 1 := by
  rcases manual_legendre_classes p oddPrime value with
    ⟨zero, _⟩ | ⟨_, _, result⟩ | ⟨nonsquare, _⟩
  · exact False.elim (nonzero zero)
  · exact result
  · exact False.elim (nonsquare square)

/-- The host-style Legendre scan returns one at every earlier tested value
    and `p-1` at its first nonresidue; at most `p-2` tests are needed. -/
theorem first_manual_symbol (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) :
    ∃ candidate : Nat,
      2 ≤ candidate ∧ candidate < p ∧
      powMod candidate ((p - 1) / 2) p = p - 1 ∧
      (∀ earlier : Nat, 2 ≤ earlier → earlier < candidate →
        powMod earlier ((p - 1) / 2) p = 1) ∧
      candidate - 1 ≤ p - 2 := by
  obtain ⟨candidate, lower, upper, nonsquare, earlierSquare, attempts⟩ :=
    first_nonresidue p oddPrime
  have candidateVal : (candidate : ZMod p).val = candidate :=
    ZMod.val_natCast_of_lt upper
  refine ⟨candidate, lower, upper, ?_, ?_, attempts⟩
  · simpa only [candidateVal] using
      symbol_of_nonsquare p oddPrime (candidate : ZMod p) nonsquare
  · intro earlier earlierLower earlierBelow
    have earlierUpper : earlier < p := by omega
    have earlierVal : (earlier : ZMod p).val = earlier :=
      ZMod.val_natCast_of_lt earlierUpper
    have earlierNonzero : (earlier : ZMod p) ≠ 0 := by
      intro zero
      have valZero := congrArg ZMod.val zero
      simp only [earlierVal, ZMod.val_zero] at valZero
      omega
    simpa only [earlierVal] using
      symbol_of_nonzero_square p oddPrime (earlier : ZMod p)
        earlierNonzero (earlierSquare earlier earlierLower earlierBelow)

end Cryptopals.OddPrimeManualLegendre66

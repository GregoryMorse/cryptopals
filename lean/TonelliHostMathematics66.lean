import TonelliSearchComplete66
import OddPrimeManualLegendre66
import OddPrimeFactorization66

set_option autoImplicit false

namespace Cryptopals.TonelliHostMathematics66

open Cryptopals.TonelliStepInvariant66 Cryptopals.TonelliSearchComplete66
open Cryptopals.OddPrimeManualLegendre66 Cryptopals.ModularArithmetic
open Cryptopals.OddPrimeFactorization66
open Cryptopals.FaultOracle

/-- Complete mathematical trace of the odd-prime handwritten route: the
    deterministic scan's manual Legendre outcomes, its finite budget, the
    manual-power loop, and the canonical answer. -/
theorem bounded_manual_tonelli (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p) (odd exponent budget : Nat)
    (positive : 0 < exponent) (oddOdd : odd % 2 = 1)
    (decomposition : p - 1 = odd * 2 ^ exponent)
    (enough : p - 2 ≤ budget)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value) :
    ∃ candidate : Nat,
      2 ≤ candidate ∧ candidate < p ∧ candidate - 1 ≤ budget ∧
      powMod candidate ((p - 1) / 2) p = p - 1 ∧
      (∀ earlier : Nat, 2 ≤ earlier → earlier < candidate →
        powMod earlier ((p - 1) / 2) p = 1) ∧
      ∃ result : ZMod p,
        Run ((powMod value.val ((odd + 1) / 2) p : Nat) : ZMod p)
          ((powMod value.val odd p : Nat) : ZMod p)
          ((powMod candidate odd p : Nat) : ZMod p)
          exponent result ∧
        some (if result.val ≤ (-result).val then result else -result) =
          canonicalSquareRoot p value := by
  obtain ⟨candidate, lower, upper, attempts, nonsquare, earlierSquare,
    result, path, canonical⟩ :=
    finite_search_and_manual_loop p oddPrime value odd exponent budget
      positive oddOdd decomposition enough nonzero square
  have candidateVal : (candidate : ZMod p).val = candidate :=
    ZMod.val_natCast_of_lt upper
  have candidateSymbol : powMod candidate ((p - 1) / 2) p = p - 1 := by
    simpa only [candidateVal] using
      symbol_of_nonsquare p oddPrime (candidate : ZMod p) nonsquare
  have earlierSymbols : ∀ earlier : Nat, 2 ≤ earlier →
      earlier < candidate → powMod earlier ((p - 1) / 2) p = 1 := by
    intro earlier earlierLower earlierBelow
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
  exact ⟨candidate, lower, upper, attempts, candidateSymbol,
    earlierSymbols, result, path, canonical⟩

/-- The complete mathematical branch needs only the odd-prime, square-input,
    and sufficient-budget conditions. The factorization is constructed. -/
theorem odd_prime_manual_root (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p) (budget : Nat)
    (enough : p - 2 ≤ budget)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value) :
    ∃ odd exponent : Nat,
      0 < exponent ∧ odd % 2 = 1 ∧
      p - 1 = odd * 2 ^ exponent ∧
      ∃ candidate : Nat,
        2 ≤ candidate ∧ candidate < p ∧ candidate - 1 ≤ budget ∧
        powMod candidate ((p - 1) / 2) p = p - 1 ∧
        (∀ earlier : Nat, 2 ≤ earlier → earlier < candidate →
          powMod earlier ((p - 1) / 2) p = 1) ∧
        ∃ result : ZMod p,
          Run ((powMod value.val ((odd + 1) / 2) p : Nat) : ZMod p)
            ((powMod value.val odd p : Nat) : ZMod p)
            ((powMod candidate odd p : Nat) : ZMod p)
            exponent result ∧
          some (if result.val ≤ (-result).val then result else -result) =
            canonicalSquareRoot p value := by
  obtain ⟨odd, exponent, positive, oddOdd, decomposition⟩ :=
    prime_minus_one_decompose p oddPrime
  obtain ⟨candidate, lower, upper, attempts, candidateSymbol,
    earlierSymbols, result, path, canonical⟩ :=
    bounded_manual_tonelli p oddPrime value odd exponent budget
      positive oddOdd decomposition enough nonzero square
  exact ⟨odd, exponent, positive, oddOdd, decomposition,
    candidate, lower, upper, attempts, candidateSymbol,
    earlierSymbols, result, path, canonical⟩

end Cryptopals.TonelliHostMathematics66

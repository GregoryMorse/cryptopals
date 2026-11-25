import TonelliRepeatedSquare66
import TonelliHostMathematics66

set_option autoImplicit false

namespace Cryptopals.TonelliExecutableCanonical66

open Cryptopals.TonelliRepeatedSquare66 Cryptopals.TonelliStepInvariant66
open Cryptopals.TonelliHostMathematics66 Cryptopals.ModularArithmetic
open Cryptopals.FaultOracle

/-- The source-shaped finite repeated-squaring and outer loops, with manual
    powers and the finite nonsquare scan, return the canonical root for every
    nonzero square in an odd prime field when the search budget is sufficient.
    This is a mathematical loop model, not a Python/C# AST proof. -/
theorem complete_executable_manual_root (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p) (budget : Nat)
    (enough : p - 2 ≤ budget)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value) :
    ∃ odd exponent candidate : Nat,
      ∃ result : ZMod p,
        0 < exponent ∧ odd % 2 = 1 ∧
        p - 1 = odd * 2 ^ exponent ∧
        2 ≤ candidate ∧ candidate < p ∧ candidate - 1 ≤ budget ∧
        powMod candidate ((p - 1) / 2) p = p - 1 ∧
        (∀ earlier : Nat, 2 ≤ earlier → earlier < candidate →
          powMod earlier ((p - 1) / 2) p = 1) ∧
        runFuel exponent
          ((powMod value.val ((odd + 1) / 2) p : Nat) : ZMod p)
          ((powMod value.val odd p : Nat) : ZMod p)
          ((powMod candidate odd p : Nat) : ZMod p)
          exponent = some result ∧
        some (if result.val ≤ (-result).val then result else -result) =
          canonicalSquareRoot p value := by
  obtain ⟨odd, exponent, positive, oddOdd, decomposition,
    candidate, lower, upper, attempts, candidateSymbol,
    earlierSymbols, result, path, canonical⟩ :=
    odd_prime_manual_root p oddPrime value budget enough nonzero square
  have computed := runFuel_of_Run
    ((powMod value.val ((odd + 1) / 2) p : Nat) : ZMod p)
    ((powMod value.val odd p : Nat) : ZMod p)
    ((powMod candidate odd p : Nat) : ZMod p)
    exponent result path exponent (le_refl _)
  exact ⟨odd, exponent, candidate, result, positive, oddOdd,
    decomposition, lower, upper, attempts, candidateSymbol,
    earlierSymbols, computed, canonical⟩

end Cryptopals.TonelliExecutableCanonical66

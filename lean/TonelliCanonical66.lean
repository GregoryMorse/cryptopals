import TonelliStepInvariant66
import Fault66CanonicalRoot

set_option autoImplicit false

namespace Cryptopals.TonelliCanonical66

open Cryptopals.TonelliStepInvariant66 Cryptopals.FaultOracle

/-- Every successful abstract Tonelli-Shanks trace yields the canonical
    smaller-sign root after the same final comparison used by the host route. -/
theorem canonical_of_trace (p : Nat) [Fact p.Prime]
    (value root residue factor result : ZMod p) (exponent : Nat)
    (path : Run root residue factor exponent result)
    (relation : root ^ 2 = value * residue) :
    some (if result.val ≤ (-result).val then result else -result) =
      canonicalSquareRoot p value := by
  have resultSquare : result ^ 2 = value :=
    run_sound root residue factor exponent result path value relation
  let chosen := if result.val ≤ (-result).val then result else -result
  have square : chosen * chosen = value := by
    by_cases smaller : result.val ≤ (-result).val
    · simpa [chosen, smaller, pow_two] using resultSquare
    · simpa [chosen, smaller, pow_two] using resultSquare
  have canonical : chosen.val ≤ (-chosen).val := by
    by_cases smaller : result.val ≤ (-result).val
    · simp [chosen, smaller]
    · have reverse : (-result).val ≤ result.val := by omega
      simpa [chosen, smaller] using reverse
  exact (canonical_square_root_of_solution p value chosen square canonical).symm

/-- The entire odd-prime branch, with its explicit nonsquare input, returns
    exactly the canonical specification. -/
theorem prime_field_loop_canonical (p : Nat) [Fact p.Prime]
    (value nonresidue : ZMod p) (odd exponent : Nat)
    (positive : 0 < exponent) (oddOdd : odd % 2 = 1)
    (decomposition : p - 1 = odd * 2 ^ exponent)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value)
    (notSquare : ¬∃ root : ZMod p, root * root = nonresidue) :
    ∃ result : ZMod p,
      Run (value ^ ((odd + 1) / 2)) (value ^ odd)
        (nonresidue ^ odd) exponent result ∧
      some (if result.val ≤ (-result).val then result else -result) =
        canonicalSquareRoot p value := by
  obtain ⟨result, path, _⟩ := prime_field_loop_terminates p value nonresidue
    odd exponent positive oddOdd decomposition nonzero square notSquare
  exact ⟨result, path, canonical_of_trace p value _ _ _ result exponent path
    (initial_square_relation value odd oddOdd)⟩

end Cryptopals.TonelliCanonical66

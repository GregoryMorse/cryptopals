import TonelliManualPower66
import TonelliNonresidueSearch66

set_option autoImplicit false

namespace Cryptopals.TonelliSearchComplete66

open Cryptopals.TonelliStepInvariant66 Cryptopals.TonelliManualPower66
open Cryptopals.TonelliNonresidueSearch66 Cryptopals.ModularArithmetic
open Cryptopals.FaultOracle

/-- For any odd prime field and square input, the finite scan from two finds
    the first nonresidue within its budget. The ensuing handwritten-power
    Tonelli-Shanks trace terminates at the canonical square root. -/
theorem finite_search_and_manual_loop (p : Nat) [Fact p.Prime]
    (oddPrime : p ≠ 2) (value : ZMod p) (odd exponent budget : Nat)
    (positive : 0 < exponent) (oddOdd : odd % 2 = 1)
    (decomposition : p - 1 = odd * 2 ^ exponent)
    (enough : p - 2 ≤ budget)
    (nonzero : value ≠ 0)
    (square : ∃ root : ZMod p, root * root = value) :
    ∃ candidate : Nat,
      2 ≤ candidate ∧ candidate < p ∧ candidate - 1 ≤ budget ∧
      (¬∃ root : ZMod p, root * root = (candidate : ZMod p)) ∧
      (∀ earlier : Nat, 2 ≤ earlier → earlier < candidate →
        ∃ root : ZMod p, root * root = (earlier : ZMod p)) ∧
      ∃ result : ZMod p,
        Run ((powMod value.val ((odd + 1) / 2) p : Nat) : ZMod p)
          ((powMod value.val odd p : Nat) : ZMod p)
          ((powMod candidate odd p : Nat) : ZMod p)
          exponent result ∧
        some (if result.val ≤ (-result).val then result else -result) =
          canonicalSquareRoot p value := by
  obtain ⟨candidate, lower, upper, nonsquare, earlier, attempts⟩ :=
    first_nonresidue p oddPrime
  have candidateVal : (candidate : ZMod p).val = candidate :=
    ZMod.val_natCast_of_lt upper
  obtain ⟨result, path, canonical⟩ :=
    manual_power_loop_canonical p value (candidate : ZMod p)
      odd exponent positive oddOdd decomposition nonzero square nonsquare
  refine ⟨candidate, lower, upper, by omega, nonsquare, earlier,
    result, ?_, canonical⟩
  simpa only [candidateVal] using path

end Cryptopals.TonelliSearchComplete66
